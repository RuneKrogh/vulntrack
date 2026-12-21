using System.Security.Claims;
using VulnTrack.Api.Auth;

namespace VulnTrack.Api.Findings;

public static class FindingAccess
{
    // Analysts, PMs and auditors see every finding. Developers only see the findings assigned to them,
    // so a developer account can't be used to read every open vulnerability.
    public static IQueryable<Finding> VisibleTo(this IQueryable<Finding> findings, ClaimsPrincipal user)
    {
        if (user.IsInRole(Roles.Analyst) || user.IsInRole(Roles.Pm) || user.IsInRole(Roles.Auditor))
        {
            return findings;
        }

        // Without a user id nothing matches, rather than matching the unassigned findings.
        var userId = user.FindFirstValue("sub");
        return string.IsNullOrEmpty(userId) ? findings.Where(_ => false) : findings.Where(f => f.AssigneeId == userId);
    }

    // The reporter's email is personal data. Analysts and PMs need it to contact the reporter during triage.
    // Developers and auditors don't, so they never get it.
    public static bool CanSeeReporterEmail(this ClaimsPrincipal user) =>
        user.IsInRole(Roles.Analyst) || user.IsInRole(Roles.Pm);

    // Assignment does not count as triage. The API uses the same rules for the form and for saving a change.
    public static FindingStatus[] AllowedStatuses(this ClaimsPrincipal user, Finding finding)
    {
        var manager = user.IsInRole(Roles.Analyst) || user.IsInRole(Roles.Pm);
        var assignedDeveloper = user.IsInRole(Roles.Developer) && finding.AssigneeId is not null &&
            finding.AssigneeId == user.FindFirstValue("sub");

        return finding.Status switch
        {
            FindingStatus.New when manager => [FindingStatus.Triaged],
            FindingStatus.Triaged when manager => [FindingStatus.InProgress, FindingStatus.AcceptedRisk],
            FindingStatus.InProgress when manager => [FindingStatus.Remediated, FindingStatus.AcceptedRisk],
            FindingStatus.Triaged when assignedDeveloper => [FindingStatus.InProgress],
            FindingStatus.InProgress when assignedDeveloper => [FindingStatus.Remediated],
            _ => [],
        };
    }

    // The severity decides how urgent a finding is. Developers may edit the other details of their findings,
    // but lowering the severity would make their own work look less urgent, so only analysts and PMs may change it.
    public static bool CanChangeSeverity(this ClaimsPrincipal user) =>
        user.IsInRole(Roles.Analyst) || user.IsInRole(Roles.Pm);
}
