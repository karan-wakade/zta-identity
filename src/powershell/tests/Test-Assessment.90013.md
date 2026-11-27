PIM only reduces risk if activating a role is a meaningful checkpoint. If tier-0 roles can be activated without MFA (or an authentication context), for many hours, or without approval, a stolen session or password for an eligible admin becomes tier-0 access with nothing in the way.

Upstream checks cover approval and notifications for Global Administrator only. This check reads the PIM role settings of every role in your tier-0 list and confirms MFA or an authentication context on activation, a maximum activation duration, and approval for the roles you require it on. Justification and eligible-assignment expiry are shown for context.

**Remediation action**

- [Configure Microsoft Entra role settings in PIM](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings): require MFA or an authentication context, shorten maximum activation, require approval for the most sensitive roles.
- Adjust the role list and thresholds in `identity-assessment.config.json`.

**Sources:** CISA SCuBA MS.AAD.7, Microsoft privileged access guidance.
<!--- Results --->
%TestResult%
