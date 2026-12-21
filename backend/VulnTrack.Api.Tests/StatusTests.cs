using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using VulnTrack.Api.Findings;

namespace VulnTrack.Api.Tests;

public sealed class StatusTests(PostgresFactory factory) : IClassFixture<PostgresFactory>
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private HttpClient Analyst => factory.CreateClientAs("alice", "analyst");

    // The developer's username doubles as their user id, and dev-1 is the developer findings can be assigned to.
    private HttpClient Developer => factory.CreateClientAs(FakeUserDirectory.Developer.Id, "developer");

    private async Task<Guid> CreateFindingAsync(bool assignToDeveloper)
    {
        var response = await Analyst.PostAsJsonAsync("/api/findings", new
        {
            title = "Session cookie without Secure flag",
            description = "The cookie is also sent over plain HTTP.",
            affectedAsset = "web",
            severity = "Medium",
            discoveredAt = "2026-11-01",
        }, Ct);
        var id = (await response.Content.ReadFromJsonAsync<FindingResponse>(Json, Ct))!.Id;
        if (assignToDeveloper)
        {
            var dueDate = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(7);
            await Analyst.PutAsJsonAsync($"/api/findings/{id}/assignment", new { assigneeId = FakeUserDirectory.Developer.Id, dueDate }, Ct);
        }

        return id;
    }

    private async Task<FindingStatus> StoredStatusAsync(Guid id) =>
        (await Analyst.GetFromJsonAsync<FindingResponse>($"/api/findings/{id}", Json, Ct))!.Status;

    [Theory]
    [InlineData("analyst")]
    [InlineData("pm")]
    public async Task AnalystOrPm_MustTriageBeforeAcceptingRisk(string role)
    {
        var id = await CreateFindingAsync(assignToDeveloper: false);
        var client = factory.CreateClientAs("alice", role);
        var url = $"/api/findings/{id}/status";

        var skipped = await client.PutAsJsonAsync(url, new { status = "AcceptedRisk" }, Ct);
        Assert.Equal(HttpStatusCode.Forbidden, skipped.StatusCode);
        (await client.PutAsJsonAsync(url, new { status = "Triaged" }, Ct)).EnsureSuccessStatusCode();
        (await client.PutAsJsonAsync(url, new { status = "AcceptedRisk" }, Ct)).EnsureSuccessStatusCode();

        var reopen = await client.PutAsJsonAsync(url, new { status = "InProgress" }, Ct);
        Assert.Equal(HttpStatusCode.Forbidden, reopen.StatusCode);
        Assert.Equal(FindingStatus.AcceptedRisk, await StoredStatusAsync(id));
    }

    [Theory]
    [InlineData("InProgress")]
    [InlineData("Remediated")]
    [InlineData("Triaged")]
    public async Task Developer_CannotAdvanceNewFindingEvenWhenAssigned(string status)
    {
        var id = await CreateFindingAsync(assignToDeveloper: true);

        var response = await Developer.PutAsJsonAsync($"/api/findings/{id}/status", new { status }, Ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(FindingStatus.New, await StoredStatusAsync(id));
    }

    [Fact]
    public async Task Developer_CanStartAndFinishAssignedWorkInOrder()
    {
        var id = await CreateFindingAsync(assignToDeveloper: true);
        var url = $"/api/findings/{id}/status";
        (await Analyst.PutAsJsonAsync(url, new { status = "Triaged" }, Ct)).EnsureSuccessStatusCode();

        var skipped = await Developer.PutAsJsonAsync(url, new { status = "Remediated" }, Ct);
        Assert.Equal(HttpStatusCode.Forbidden, skipped.StatusCode);
        var accepted = await Developer.PutAsJsonAsync(url, new { status = "AcceptedRisk" }, Ct);
        Assert.Equal(HttpStatusCode.Forbidden, accepted.StatusCode);

        (await Developer.PutAsJsonAsync(url, new { status = "InProgress" }, Ct)).EnsureSuccessStatusCode();
        (await Developer.PutAsJsonAsync(url, new { status = "Remediated" }, Ct)).EnsureSuccessStatusCode();

        var reopen = await Developer.PutAsJsonAsync(url, new { status = "InProgress" }, Ct);
        Assert.Equal(HttpStatusCode.Forbidden, reopen.StatusCode);
        Assert.Equal(FindingStatus.Remediated, await StoredStatusAsync(id));
    }

    [Fact]
    public async Task Developer_SeesOnlyTheNextStepAndClosesTheFindingAfterTriage()
    {
        var id = await CreateFindingAsync(assignToDeveloper: true);
        var url = $"/api/findings/{id}";
        var developer = Developer;
        var before = await developer.GetFromJsonAsync<DashboardResponse>("/api/dashboard", Json, Ct);
        Assert.Empty((await developer.GetFromJsonAsync<FindingResponse>(url, Json, Ct))!.AllowedStatuses);

        var skipped = await developer.PutAsJsonAsync($"{url}/status", new { status = "Remediated" }, Ct);
        Assert.Equal(HttpStatusCode.Forbidden, skipped.StatusCode);
        var after = await developer.GetFromJsonAsync<DashboardResponse>("/api/dashboard", Json, Ct);
        Assert.Equal(before!.OpenBySeverity[Severity.Medium], after!.OpenBySeverity[Severity.Medium]);

        (await Analyst.PutAsJsonAsync($"{url}/status", new { status = "Triaged" }, Ct)).EnsureSuccessStatusCode();
        var triaged = await developer.GetFromJsonAsync<FindingResponse>(url, Json, Ct);
        Assert.Equal([FindingStatus.InProgress], triaged!.AllowedStatuses);
        var started = await developer.PutAsJsonAsync($"{url}/status", new { status = "InProgress" }, Ct);
        Assert.Equal([FindingStatus.Remediated], (await started.Content.ReadFromJsonAsync<FindingResponse>(Json, Ct))!.AllowedStatuses);
        var finished = await developer.PutAsJsonAsync($"{url}/status", new { status = "Remediated" }, Ct);
        Assert.Empty((await finished.Content.ReadFromJsonAsync<FindingResponse>(Json, Ct))!.AllowedStatuses);
        var closed = await developer.GetFromJsonAsync<DashboardResponse>("/api/dashboard", Json, Ct);
        Assert.Equal(before.OpenBySeverity[Severity.Medium] - 1, closed!.OpenBySeverity[Severity.Medium]);
    }

    [Theory]
    [InlineData("analyst", "AcceptedRisk")]
    [InlineData("pm", "AcceptedRisk")]
    [InlineData("analyst", "Remediated")]
    [InlineData("pm", "Remediated")]
    public async Task AnalystOrPm_CanCloseWorkInProgress(string role, string status)
    {
        var id = await CreateFindingAsync(assignToDeveloper: false);
        var url = $"/api/findings/{id}/status";
        var client = factory.CreateClientAs("alice", role);
        (await client.PutAsJsonAsync(url, new { status = "Triaged" }, Ct)).EnsureSuccessStatusCode();
        (await client.PutAsJsonAsync(url, new { status = "InProgress" }, Ct)).EnsureSuccessStatusCode();
        (await client.PutAsJsonAsync(url, new { status }, Ct)).EnsureSuccessStatusCode();

        Assert.Equal(Enum.Parse<FindingStatus>(status), await StoredStatusAsync(id));
    }

    [Fact]
    public async Task Developer_GetsNotFoundForFindingsOfOthers()
    {
        var id = await CreateFindingAsync(assignToDeveloper: true);
        var url = $"/api/findings/{id}/status";
        (await Analyst.PutAsJsonAsync(url, new { status = "Triaged" }, Ct)).EnsureSuccessStatusCode();
        var other = factory.CreateClientAs("dev-2", "developer");

        var response = await other.PutAsJsonAsync(url, new { status = "InProgress" }, Ct);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(FindingStatus.Triaged, await StoredStatusAsync(id));
    }

    [Theory]
    [InlineData("auditor")]
    [InlineData("")]
    public async Task AuditorOrNoRole_Returns403(string role)
    {
        var id = await CreateFindingAsync(assignToDeveloper: false);

        var response = await factory.CreateClientAs("bob", role).PutAsJsonAsync($"/api/findings/{id}/status", new { status = "Remediated" }, Ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(FindingStatus.New, await StoredStatusAsync(id));
    }

    [Fact]
    public async Task WithoutLogin_Returns401()
    {
        var id = await CreateFindingAsync(assignToDeveloper: false);
        using var request = new HttpRequestMessage(HttpMethod.Put, $"/api/findings/{id}/status") { Content = JsonContent.Create(new { status = "Remediated" }) };
        request.Headers.Add("X-CSRF", "1");

        var response = await factory.CreateClient().SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task UnknownFinding_Returns404()
    {
        var response = await Analyst.PutAsJsonAsync($"/api/findings/{Guid.NewGuid()}/status", new { status = "Triaged" }, Ct);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    public static TheoryData<string, object> InvalidRequests => new()
    {
        { "unknown status", new { status = "Closed" } },
        { "numeric status", new { status = 3 } },
        { "missing status", new { } },
    };

    [Theory]
    [MemberData(nameof(InvalidRequests))]
    public async Task InvalidStatus_Returns400(string reason, object body)
    {
        var id = await CreateFindingAsync(assignToDeveloper: false);

        var response = await Analyst.PutAsJsonAsync($"/api/findings/{id}/status", body, Ct);

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{reason}: {response.StatusCode}");
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
}
