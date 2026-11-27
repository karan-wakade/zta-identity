Cross-tenant synchronization lets a partner tenant create and update user objects in your tenant. Combined with inbound automatic redemption, those users appear without any invitation or consent step. Attackers who compromise a source tenant have used this to plant accounts in target tenants and move laterally.

This check lists partners allowed to synchronize users inbound and flags those not on your expected list.

**Remediation action**

- Disable inbound sync for partners that don't need it: [Configure cross-tenant synchronization](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-configure).
- Add expected partner tenant IDs to `ExpectedSyncPartnerTenantIds` in `identity-assessment.config.json`.
<!--- Results --->
%TestResult%
