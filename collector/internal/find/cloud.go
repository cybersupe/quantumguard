package find

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Cloud reads keys, certificates and TLS policies from cloud accounts. It runs the provider's own command-line tool,
// with the sign-in that is already set up on this computer. We never see or send those credentials, and only the
// read-only commands below are used.
type run func(args ...string) (any, error)

func tool(ctx context.Context, name string) run {
	return func(args ...string) (any, error) {
		path, err := exec.LookPath(name)
		if err != nil {
			return nil, fmt.Errorf("the %s command is not installed here", name)
		}
		limit, stop := context.WithTimeout(ctx, 90*time.Second)
		defer stop()
		text, err := exec.CommandContext(limit, path, args...).Output()
		if err != nil {
			// The tool's own message can hold account details, so only the command is named
			return nil, fmt.Errorf("%s %s did not work. Run it here by hand to see why", name, strings.Join(args[:min(2, len(args))], " "))
		}
		var out any
		if err := json.Unmarshal(text, &out); err != nil {
			return nil, fmt.Errorf("%s gave an unexpected answer", name)
		}
		return out, nil
	}
}

// at walks into JSON: at(v, "Certificate", "KeyAlgorithm")
func at(v any, path ...string) any {
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	return v
}
func str(v any, path ...string) string { s, _ := at(v, path...).(string); return cut(s, 300) }
func list(v any, path ...string) []any { l, _ := at(v, path...).([]any); return l }
func yes(v any, path ...string) bool   { b, _ := at(v, path...).(bool); return b }

func Cloud(ctx context.Context, provider string, regions []string, out func(Item)) error {
	switch provider {
	case "aws":
		return aws(tool(ctx, "aws"), regions, out)
	case "azure":
		return azure(tool(ctx, "az"), out)
	case "gcp":
		return gcp(tool(ctx, "gcloud"), out)
	}
	return errors.New("unknown cloud provider")
}

func aws(run run, regions []string, out func(Item)) error {
	who, err := run("sts", "get-caller-identity", "--output", "json")
	if err != nil {
		return err
	}
	if len(regions) == 0 {
		return errors.New("add at least one region to aws_regions in the local settings")
	}
	account := "AWS " + str(who, "Account")
	var problems []error
	for _, region := range regions {
		ask := func(args ...string) any {
			v, err := run(append(args, "--region", region, "--output", "json")...)
			if err != nil {
				problems = append(problems, err)
			}
			return v
		}
		for _, k := range list(ask("kms", "list-keys"), "Keys") {
			id := str(k, "KeyId")
			key := at(ask("kms", "describe-key", "--key-id", id), "KeyMetadata")
			if str(key, "KeyManager") == "AWS" || str(key, "KeyState") == "PendingDeletion" {
				continue
			}
			data := map[string]any{"provider": "aws", "region": region, "id": id, "spec": str(key, "KeySpec"), "usage": str(key, "KeyUsage"), "enabled": yes(key, "Enabled"), "rotation": ""}
			if str(key, "KeySpec") == "SYMMETRIC_DEFAULT" && str(key, "Origin") == "AWS_KMS" {
				data["rotation"] = "off"
				if yes(ask("kms", "get-key-rotation-status", "--key-id", id), "KeyRotationEnabled") {
					data["rotation"] = "on"
				}
			}
			out(Item{"cloud_key", account, region + "/" + id, data})
		}
		for _, c := range list(ask("acm", "list-certificates", "--includes", "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"), "CertificateSummaryList") {
			arn := str(c, "CertificateArn")
			d := at(ask("acm", "describe-certificate", "--certificate-arn", arn), "Certificate")
			out(Item{"cloud_certificate", account, arn, map[string]any{"provider": "aws", "region": region, "id": arn, "name": str(d, "DomainName"), "key": str(d, "KeyAlgorithm"), "signature": str(d, "SignatureAlgorithm"), "not_after": str(d, "NotAfter"), "status": str(d, "Status")}})
		}
		for _, lb := range list(ask("elbv2", "describe-load-balancers"), "LoadBalancers") {
			arn := str(lb, "LoadBalancerArn")
			for _, l := range list(ask("elbv2", "describe-listeners", "--load-balancer-arn", arn), "Listeners") {
				if policy := str(l, "SslPolicy"); policy != "" {
					port, _ := at(l, "Port").(float64)
					out(Item{"cloud_tls", account, str(l, "ListenerArn"), map[string]any{"provider": "aws", "region": region, "id": str(l, "ListenerArn"), "name": str(lb, "LoadBalancerName"), "port": int(port), "policy": policy}})
				}
			}
		}
	}
	return errors.Join(problems...)
}

func azure(run run, out func(Item)) error {
	who, err := run("account", "show", "--output", "json")
	if err != nil {
		return err
	}
	account := "Azure " + str(who, "name")
	vaults, err := run("keyvault", "list", "--output", "json")
	if err != nil {
		return err
	}
	var problems []error
	ask := func(args ...string) []any {
		v, err := run(append(args, "--output", "json")...)
		if err != nil {
			problems = append(problems, err)
		}
		return list(map[string]any{"x": v}, "x")
	}
	one := func(args ...string) any {
		v, err := run(append(args, "--output", "json")...)
		if err != nil {
			problems = append(problems, err)
		}
		return v
	}
	for _, v := range list(map[string]any{"x": vaults}, "x") {
		vault := str(v, "name")
		for _, k := range ask("keyvault", "key", "list", "--vault-name", vault) {
			id := str(k, "kid")
			key := one("keyvault", "key", "show", "--id", id)
			spec := str(key, "key", "kty")
			if curve := str(key, "key", "crv"); curve != "" {
				spec += " " + curve
			} else if n := str(key, "key", "n"); n != "" { // the public modulus, base64: only its length is used
				raw, _ := at(key, "key", "n").(string)
				spec = fmt.Sprintf("%s %d", spec, (len(raw)*6/8)/16*16*8)
			}
			out(Item{"cloud_key", account, id, map[string]any{"provider": "azure", "region": str(v, "location"), "id": id, "spec": spec, "usage": "", "enabled": yes(key, "attributes", "enabled"), "rotation": ""}})
		}
		for _, c := range ask("keyvault", "certificate", "list", "--vault-name", vault) {
			id := str(c, "id")
			d := one("keyvault", "certificate", "show", "--id", id)
			size, _ := at(d, "policy", "keyProperties", "keySize").(float64)
			key := strings.TrimSpace(fmt.Sprintf("%s %v", str(d, "policy", "keyProperties", "keyType"), at(d, "policy", "keyProperties", "curve")))
			if size > 0 {
				key = fmt.Sprintf("%s %d", str(d, "policy", "keyProperties", "keyType"), int(size))
			}
			out(Item{"cloud_certificate", account, id, map[string]any{"provider": "azure", "region": str(v, "location"), "id": id, "name": str(d, "policy", "x509CertificateProperties", "subject"), "key": strings.TrimSuffix(key, " <nil>"), "signature": "", "not_after": str(c, "attributes", "expires"), "status": ""}})
		}
	}
	return errors.Join(problems...)
}

func gcp(run run, out func(Item)) error {
	who, err := run("config", "list", "--format", "json")
	if err != nil {
		return err
	}
	project := str(who, "core", "project")
	if project == "" {
		return errors.New("no project is set. Run gcloud config set project first")
	}
	account := "Google Cloud " + project
	var problems []error
	ask := func(args ...string) []any {
		v, err := run(append(args, "--format", "json")...)
		if err != nil {
			problems = append(problems, err)
		}
		return list(map[string]any{"x": v}, "x")
	}
	for _, place := range ask("kms", "locations", "list") {
		region := str(place, "locationId")
		for _, ring := range ask("kms", "keyrings", "list", "--location", region) {
			for _, k := range ask("kms", "keys", "list", "--keyring", str(ring, "name")) {
				rotation := "off"
				if str(k, "rotationPeriod") != "" {
					rotation = "on"
				}
				if str(k, "purpose") != "ENCRYPT_DECRYPT" {
					rotation = ""
				}
				out(Item{"cloud_key", account, str(k, "name"), map[string]any{"provider": "gcp", "region": region, "id": str(k, "name"), "spec": str(k, "versionTemplate", "algorithm"), "usage": str(k, "purpose"), "enabled": str(k, "primary", "state") != "DISABLED", "rotation": rotation}})
			}
		}
	}
	for _, p := range ask("compute", "ssl-policies", "list") {
		out(Item{"cloud_tls", account, str(p, "selfLink"), map[string]any{"provider": "gcp", "region": "", "id": str(p, "selfLink"), "name": str(p, "name"), "port": 0, "policy": str(p, "profile") + " " + str(p, "minTlsVersion")}})
	}
	return errors.Join(problems...)
}
