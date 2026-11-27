Named locations marked as *trusted* reduce sign-in risk scores and are commonly excluded from MFA and other Conditional Access policies. If a trusted range is far wider than your actual egress addresses, for example a whole ISP or cloud provider block, an attacker who rents an address in that range is treated as being on your network.

This check lists trusted IP ranges broader than the limits in the config file (`TrustedLocationMinIPv4Prefix`, default /16; `TrustedLocationMinIPv6Prefix`, default /32) and the enabled policies that exclude trusted locations.

**Remediation action**

- Narrow trusted ranges to your real egress IPs: [Named locations](https://learn.microsoft.com/entra/identity/conditional-access/concept-assignment-network).
- Prefer device or authentication-strength requirements over location-based MFA exclusions.
<!--- Results --->
%TestResult%
