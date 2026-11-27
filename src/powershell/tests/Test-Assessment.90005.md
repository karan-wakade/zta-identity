Partners and service providers can hold directory roles in your tenant through granular delegated admin privileges (GDAP) or the older delegated admin privileges (DAP). Those principals live in the partner's tenant, so their sign-in security, offboarding and MFA are outside your control. Partner access has been abused as a supply-chain route into customer tenants.

This check lists every organization other than your own whose principals hold active directory role assignments, the roles they hold, and whether the organization is on your approved list.

**Remediation action**

- Remove partner relationships you don't need, and reduce GDAP roles to the minimum: [Delegated administration privileges](https://learn.microsoft.com/partner-center/customers/gdap-introduction).
- Add approved partner tenant IDs to `ApprovedPartnerTenantIds` in `identity-assessment.config.json`.
<!--- Results --->
%TestResult%
