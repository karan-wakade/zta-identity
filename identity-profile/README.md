# Identity profile for the Zero Trust Assessment

A customised run of Microsoft's [Zero Trust Assessment](https://github.com/microsoft/zerotrustassessment) (ZTA) that:

- runs only **Identity** and **AI** pillar tests (111 by default: 81 upstream + 30 new `900xx` checks),
- reads **settings and policies** rather than every object in the tenant,
- skips the bulk exports that hang on large tenants (applications, service principals, sign-in logs, devices),
- exports users and registration details **only for privileged and break-glass accounts**,
- requests a **trimmed list of 23 read-only Graph scopes** instead of the upstream list.

Unofficial fork (module version 3.1.0). Not affiliated with or supported by Microsoft. MIT licensed, like upstream.

## Folder contents

| File | What it is | Edit it? |
| --- | --- | --- |
| `identity-assessment.config.json` (copy to `.local.json`) | Tenant, break-glass accounts, thresholds, allow-lists, excluded tests | **Yes, before every first run** |
| `graph-scopes.json` | The Graph scopes to consent | Only if you add tests |
| `Grant-IdentityAssessmentConsent.ps1` | Consents the scopes for your account only and verifies the grant | No |
| `Start-IdentityAssessment.ps1` | Runs the assessment | No |

## Run it

### 1. Get the code

```powershell
git clone https://github.com/karan-wakade/zta-identity.git
cd zta-identity
```

No git? Use **Code > Download ZIP** on the repository page, extract it, then run `Get-ChildItem -Recurse | Unblock-File` in the folder.

Requirements: Windows, PowerShell 7.6 or later. The first `Import-Module` downloads the module's pinned dependencies (PSFramework, Microsoft.Graph.Authentication and others) from the PowerShell Gallery into `%APPDATA%\ZeroTrustAssessment\Modules`.

The patched files are no longer signed by Microsoft. In a normal PowerShell session run `Set-ExecutionPolicy -Scope Process Bypass` first. If your laptop enforces WDAC / Constrained Language Mode, the module will refuse to start; ask for an exception or run from an approved admin VM.

### 2. Edit the config

Copy the template and edit the **copy**. It is git-ignored, so your tenant details can't be committed by accident:

```powershell
cd identity-profile
Copy-Item identity-assessment.config.json identity-assessment.config.local.json
```

In `identity-assessment.config.local.json` set at least:

- `TenantId`: tenant GUID or `*.onmicrosoft.com` domain.
- `GlobalSettings.EmergencyAccessAccounts`: your break-glass accounts (UPN or object ID; a group by ID).
- `TestSettings`: fill the allow-lists you know (federated domains, approved partner tenants). Empty lists produce *Investigate* results that list what was found, so you can fill them after the first run.

Then preview the selection without signing in:

```powershell
./Start-IdentityAssessment.ps1 -ListTests
```

### 3. Consent the permissions (once, for your account only)

1. In PIM activate **Application Administrator** (or Cloud Application Administrator). Do **not** activate Privileged Role Administrator or Global Administrator: those are the only roles that show *Consent on behalf of your organization*, so without them the grant can only be for you.
2. Run `./Grant-IdentityAssessmentConsent.ps1 -ShowOnly` to review the list, then `./Grant-IdentityAssessmentConsent.ps1`.
3. Accept the prompt. The script checks your token has every scope and shows the grant's consent type, which must be `Principal`.
4. Confirm in Entra audit logs: *Consent to application* → `ConsentContext.OnBehalfOfAll = False`.

If you consented for the earlier ZTA run, the prompt only asks for the three new scopes, because consenting adds to the same personal grant.

### 4. Run

Activate **Global Reader** in PIM (it covers the reads), then:

```powershell
./Start-IdentityAssessment.ps1
```

The report opens when done: `identity-report/ZeroTrustAssessmentReport.html`. Logs are in `identity-report/zt-export/logs/<run>/`. If it stops during the test stage, rerun with `-Resume` to reuse the collected data.

**"Windows reused an old sign-in token"**: Graph PowerShell signs in through Windows, which can keep handing out a token from before your PIM activation. Closing PowerShell doesn't clear it. Run:

```powershell
./Start-IdentityAssessment.ps1 -FreshSignIn
```

This removes the account's cached sign-in, so other apps that use the Windows sign-in may ask you to sign in again.

**"has no active Global Reader role"**: the script prints the account and tenant it signed in with. Check that they match where you activated the role. If it picked the wrong account, `-FreshSignIn` lets you choose again.

### 5. Clean up

- Move the report somewhere access-controlled and delete `identity-report/zt-export` (it contains raw tenant data).
- Revoke or trim your personal Graph PowerShell grant if you don't use it day to day.

## Permissions

All delegated, all read-only. **New** = not in the grant from the earlier ZTA run.

| Scope | Used for | New |
| --- | --- | --- |
| AccessReview.Read.All | 90016 access reviews | **Yes** |
| Application.Read.All | Agent identity exports, agent and AI app permissions, command-line tool checks | |
| AuditLog.Read.All | Registration details and sign-in activity for privileged users, agent overview | |
| CopilotPackages.Read.All | 61005 Agent Registry | |
| CrossTenantInformation.ReadBasic.All | Resolving partner tenant names | |
| Directory.Read.All | Users, groups, roles, domains, group settings, organization | |
| DirectoryRecommendations.Read.All | Entra recommendations | |
| Domain.Read.All | 90001 federation settings of federated domains | **Yes** |
| EntitlementManagement.Read.All | Access package checks | |
| IdentityRiskEvent.Read.All | Risk detection triage | |
| IdentityRiskyServicePrincipal.Read.All | Risky workload identity triage | |
| IdentityRiskyUser.Read.All | Risky user triage | |
| LifecycleWorkflows-Workflow.Read.All | 61013 agent lifecycle | |
| OnPremDirectorySynchronization.Read.All | 90006 soft/hard-match protections | **Yes** |
| Policy.Read.All | Authorization, auth methods, cross-tenant, device registration, PIM policies | |
| Policy.Read.ConditionalAccess | Conditional Access and named locations | |
| Policy.Read.PermissionGrant | Consent policies | |
| PrivilegedAccess.Read.AzureAD | PIM role checks | |
| PrivilegedAssignmentSchedule.Read.AzureADGroup | PIM for groups | |
| PrivilegedEligibilitySchedule.Read.AzureADGroup | PIM for groups | |
| Reports.Read.All | Authentication method reports | |
| RoleManagement.Read.All | Roles, assignments, PIM policies | |
| UserAuthenticationMethod.Read.All | Break-glass and privileged users' methods | |

Dropped compared with upstream: AttackSimulation, CustomSecAttributeAssignment, all DeviceManagement*, NetworkAccess, SecurityAlert, SecurityEvents, SecurityIdentitiesHealth, SecurityIdentitiesSensors, SecurityIncident, ThreatHunting.

What the scopes can actually read is limited by your directory roles (delegated permissions are the overlap of the two).

## New checks (900xx)

| ID | Check | Config keys |
| --- | --- | --- |
| 90001 | Federated domains are expected; issuer, sign-in host, cert expiry, MFA trust | `ExpectedFederatedDomains` |
| 90002 | External authentication methods (third-party MFA) are expected and scoped | `ExpectedExternalAuthMethods` |
| 90003 | No inbound MFA/device trust or auto-redemption on the default cross-tenant policy; partners listed | |
| 90004 | Inbound cross-tenant sync only from expected partners | `ExpectedSyncPartnerTenantIds` |
| 90005 | Only approved external organizations (GDAP/DAP) hold directory roles | `ApprovedPartnerTenantIds` |
| 90006 | Sync blocks soft-match and hard-match takeover of cloud accounts | |
| 90007 | CA exclusions have a fallback policy (break-glass exempt) | `ExemptCaExclusionObjectIds` |
| 90008 | CA policies don't reference deleted users, groups or roles | |
| 90009 | CA policies not left report-only/disabled (incl. Microsoft-managed) | `CaStaleDays` |
| 90010 | Self-service sign-up, trial subscriptions, MSOnline PowerShell blocked | |
| 90011 | Microsoft 365 group creation restricted, guests can't own groups | |
| 90012 | Email OTP not for members, system-preferred MFA, registration campaign, OTP methods | |
| 90013 | PIM activation for tier-0 roles: MFA/auth context, max duration, approval | `Tier0RoleTemplateIds`, `PimApprovalRequiredRoleTemplateIds`, `PimMaxActivationHours` |
| 90014 | Trusted named locations are not overly broad | `TrustedLocationMinIPv4Prefix`, `TrustedLocationMinIPv6Prefix` |
| 90015 | Certificate-based auth uses high-affinity bindings | |
| 90016 | Recurring access reviews for privileged roles and guests | |
| 90017 | AI: agent blueprints don't use client secrets or certificates | |
| 90018 | AI: blueprints don't let agents inherit all permissions of an API (see note) | |
| 90019 | AI: agents and agent users don't hold directory roles or high-risk Graph permissions | `ApprovedPrivilegedAgentIds`, `HighRiskPermissionPatterns`, `AgentPermissionLookupLimit` |
| 90020 | AI: agent blueprints from other organizations are approved and verified | `ApprovedAgentPublisherTenantIds` |
| 90021 | AI: third-party AI apps don't have unapproved access to company data | `AiAppNamePrefixes`, `ApprovedAiAppIds`, `HighRiskPermissionPatterns` |
| 90022 | Groups excluded from CA policies are role-assignable or in a restricted admin unit | |
| 90023 | AI: MCP clients of the Microsoft MCP Server for Enterprise are approved | `ApprovedMcpClientAppIds` |
| 90024 | Admin command-line tools require assignment | `RestrictedCommandLineTools` |
| 90025 | Authentication contexts used by PIM are enforced by an enabled CA policy | |
| 90026 | MFA policies don't exempt trusted networks | `AcceptedLocationExceptionPolicyIds` |
| 90027 | Apps excluded from all-apps CA policies are covered by another policy | `ExemptCaExcludedAppIds` |
| 90028 | Custom authentication strengths don't accept SMS, voice, reusable TAP or a single factor | |
| 90029 | Admins are limited to device-bound passkeys | |
| 90030 | Named locations are used by an enabled CA policy | |

90018 reads blueprint inheritance settings, which Microsoft documents as needing **Agent ID Administrator** (or ownership of the blueprint). With Global Reader alone it may report *Investigate* and say what it couldn't read. Nothing else in the run needs that role.

A `.local.json` made before 90017 to 90030 were added keeps working; the new checks use built-in defaults for keys it doesn't have.

Results are **Fail** (fix it), **Investigate** (review the list, then add expected items to the config so later runs pass), or **Pass**.

## Excluded upstream tests

Listed by reason in `ExcludeTests`; move an ID out of its list to run it again.

- **OffByDefault** – app/service principal permission and ownership checks, and admin count checks. Several need the app exports this profile skips.
- **NeedsFullObjectExport** – need every user, app, SP or sign-in; these caused the hang.
- **NeedsAzureOrSentinel** – read Azure, Sentinel or Defender for Cloud.
- **OutsideIdentityScope** – tagged AI but really Purview (labels, DLP, insider risk) or Global Secure Access.
- **UpstreamPlaceholder** – not implemented upstream yet; they always show "Planned for future release".

21860 (Entra diagnostic settings) stays in but only runs with `"ConnectAzure": true`.

## Code changes (for review)

All changes are marked `[Custom]` in the source.

| File | Change |
| --- | --- |
| `src/powershell/private/custom/*` | New helpers: pillar filter, targeted user export, config reader, markdown table, bulk object lookup |
| `src/powershell/private/export/Export-ZtTenantData.ps1` | Honours `Custom.Pillars`, `Custom.ExcludeExports`, targeted replacements |
| `src/powershell/private/export/Invoke-ZtTenantDataExport.ps1` | Dispatches the `TargetedUser` export type |
| `src/powershell/assets/export-tenant.config.psd1` | Adds targeted `User` and `UserRegistrationDetails` entries (only used in the profile) |
| `src/powershell/assets/export-model/User-model.json` | Table schema so an empty user export still loads |
| `src/powershell/private/tenantinfo/Invoke-ZtTenantInfo.ps1` | Skips overview tiles for excluded pillars and the sign-in based tiles |
| `src/powershell/private/tenantinfo/Add-ZtTenantOverview.ps1` | Tolerates missing Intune scope |
| `src/powershell/public/Get-ZtGraphScope.ps1` | Uses the trimmed scope list when set |
| `src/powershell/tests/Test-Assessment.900*.ps1/.md` | The 30 new checks |

Without `Start-IdentityAssessment.ps1` setting the `ZeroTrustAssessment.Custom.*` values, the module behaves exactly like upstream.

## Updating from upstream

```powershell
git remote add upstream https://github.com/microsoft/zerotrustassessment.git
git fetch upstream
git merge upstream/main
```

Conflicts, if any, will be in the handful of patched upstream files above. Re-check the placeholder list against new releases; upstream may implement some of them.
