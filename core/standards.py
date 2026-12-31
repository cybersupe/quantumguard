"""What each finding has to do with standards. These are pointers for people who collect evidence.

A pointer says "this result may help with that requirement". It never says that a requirement is met. The wording is
ours; read the standard itself for the requirement. An assessor decides."""

NAMES = {
    "ir8547": ("NIST IR 8547", "Transition to Post-Quantum Cryptography Standards"),
    "fips203": ("FIPS 203", "ML-KEM, post-quantum key establishment"),
    "fips204": ("FIPS 204", "ML-DSA, post-quantum signatures"),
    "fips205": ("FIPS 205", "SLH-DSA, hash-based post-quantum signatures"),
    "800-52": ("NIST SP 800-52 Rev. 2", "Guidelines for TLS"),
    "800-131a": ("NIST SP 800-131A Rev. 2", "Transitioning cryptographic algorithms and key lengths"),
    "800-57": ("NIST SP 800-57 Part 1", "Key management"),
    "csf-am": ("NIST CSF 2.0, ID.AM", "Asset management"),
    "csf-ra": ("NIST CSF 2.0, ID.RA-01", "Vulnerabilities in assets are identified"),
    "csf-ds1": ("NIST CSF 2.0, PR.DS-01", "Data at rest is protected"),
    "csf-ds2": ("NIST CSF 2.0, PR.DS-02", "Data in transit is protected"),
    "csf-ps": ("NIST CSF 2.0, PR.PS-02", "Software is maintained"),
    "csf-cm": ("NIST CSF 2.0, DE.CM", "Continuous monitoring"),
    "iso-5.9": ("ISO/IEC 27001:2022, A.5.9", "Inventory of assets"),
    "iso-8.8": ("ISO/IEC 27001:2022, A.8.8", "Technical vulnerabilities"),
    "iso-8.24": ("ISO/IEC 27001:2022, A.8.24", "Use of cryptography"),
    "pci-3.6": ("PCI DSS v4.0.1, 3.6", "Cryptographic keys are secured"),
    "pci-4.2.1": ("PCI DSS v4.0.1, 4.2.1", "Strong cryptography for card data in transit"),
    "pci-4.2.1.1": ("PCI DSS v4.0.1, 4.2.1.1", "Inventory of trusted keys and certificates"),
    "pci-12.3.3": ("PCI DSS v4.0.1, 12.3.3", "Cryptographic suites and protocols are documented and reviewed"),
    "soc-6.1": ("SOC 2, CC6.1", "Logical access security, including encryption"),
    "soc-6.7": ("SOC 2, CC6.7", "Data in transmission is protected"),
    "soc-7.1": ("SOC 2, CC7.1", "Detecting vulnerabilities and configuration changes"),
}
# What having an inventory and repeating it may support, whatever was found
INVENTORY = ["csf-am", "csf-cm", "iso-5.9", "pci-12.3.3", "pci-4.2.1.1", "soc-7.1"]
_TLS = ["800-52", "csf-ds2", "iso-8.24", "pci-4.2.1", "soc-6.7"]
_CERT = ["csf-ds2", "iso-8.24", "pci-4.2.1", "soc-6.7"]
_KEY = ["800-57", "csf-ds1", "iso-8.24", "pci-3.6", "soc-6.1"]
_OLD = ["csf-ra", "csf-ps", "iso-8.8", "soc-7.1"]
GROUPS = {"tls": _TLS, "cert": _CERT, "key": _KEY, "old": _OLD,
          "kem": ["ir8547", "fips203", "csf-ra", "iso-8.24", "pci-12.3.3"],
          "sign": ["ir8547", "fips204", "fips205", "csf-ra", "iso-8.24", "pci-12.3.3"]}


def of(group: str) -> list[dict]:
    return [{"id": k, "name": NAMES[k][0], "about": NAMES[k][1]} for k in GROUPS[group]]
