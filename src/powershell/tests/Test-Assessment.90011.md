By default every user can create Microsoft 365 groups, and each group brings a mailbox, SharePoint site and optionally a Team owned by its creator. Unrestricted creation spreads data stores that no one reviews and makes it easy to share access widely. Guest group owners can manage membership of groups that hold internal data.

This check reads the `Group.Unified` directory settings and confirms creation is limited to a group or admins and that guests can't own groups. Guest add and access settings are shown for context.

**Remediation action**

- [Restrict who can create Microsoft 365 groups](https://learn.microsoft.com/microsoft-365/solutions/manage-creation-of-groups).
- Set `AllowGuestsToBeGroupOwner` to `false` in the `Group.Unified` settings.

**Sources:** CIS Microsoft 365 Foundations, Maester MT.1055.
<!--- Results --->
%TestResult%
