# Pilot: 30 days with a first customer

One site, one or two collectors, free of charge unless agreed otherwise in writing. Text in [brackets] must be filled in.

## Before the first day

- [ ] Permission to scan, signed (below). No signature, no scan
- [ ] A named contact on both sides, and how to reach them during a scan
- [ ] The customer has read what the collector sends (COLLECTOR.md), and agrees that it may leave their network
- [ ] Terms and data processing agreement, **checked by a lawyer first**
- [ ] Fragile devices listed for `deny_networks`
- [ ] The customer's monitoring team knows the collector's address and the times

## Permission to scan

> [Customer] owns or is allowed to test these networks: [list]. It permits MANGSRI Technologies, operated by Mangsri QuantumGuard LLC, to run the QuantumGuard collector there from [date] to [date], between [times]. These must not be touched: [list]. [Customer] can stop at any time with the collector's stop command or by telling [name, telephone].
>
> Name, position, date, signature

## The month

| Week | What | Finished when |
|---|---|---|
| 1 | Create the organization, two-step sign-in, invite people. Install one collector. Run `preview` and read it together. First scan of one small network | The customer has seen what is sent and what was found |
| 2 | Check 30 findings by hand with their engineer: right, wrong, or not important. Look for things we missed | The accuracy table is filled in |
| 3 | Widen the scope. Weekly scans. Owners and dates for the five most important repairs. Connect one tool | At least one repair is confirmed by a new scan |
| 4 | Executive report to the decision maker. Decide | Yes, no, or what is missing |

## Accuracy, measured with the customer

| Kind | Checked | Right | Wrong | Missed by us |
|---|---|---|---|---|
| TLS | | | | |
| SSH | | | | |
| Certificates | | | | |
| Computer | | | | |

## What success means

Agree on this in week 1: [for example: 95% of checked findings are right; no outage caused; the team would miss it if it were gone].

## Say this plainly

- This is a pilot version. Nobody outside has tested its security yet.
- It is not an audit and gives no certification.
- It was not yet tried with your Entra ID, Okta, Splunk, Sentinel, ServiceNow or Jira. We do that together in week 3.
- The hosted service has no promised uptime. Backups must be switched on before the pilot starts.

## The end

Download the inventory, certificates, evidence and CBOM. Revoke and delete the collectors, which deletes what they found. Remove the program. Delete the organization if the customer does not continue. Backups with the data expire after [days].

## Demonstration without a customer's data

    sudo python lab/lab.py

This starts 15 real servers on one Linux computer, some of them badly configured on purpose. Install a collector there with `allow_networks: ["10.77.0.0/27"]` and `deny_networks: ["10.77.0.24"]`. Everything shown is a real scan. Say that it is a lab.

Ten minutes: `preview` (what leaves the network), scan, overview, one finding with its repair, certificates, stop button, executive report.
