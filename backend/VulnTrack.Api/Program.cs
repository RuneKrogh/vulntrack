using System.Text.Json.Serialization;
using VulnTrack.Api.Audit;
using VulnTrack.Api.Auth;
using VulnTrack.Api.Data;
using VulnTrack.Api.Findings;
using VulnTrack.Api.Security;
using VulnTrack.Api.Users;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

// Docker secrets are files in /run/secrets. A file named Encryption__Key becomes the setting Encryption:Key.
builder.Configuration.AddKeyPerFile("/run/secrets", optional: true);

builder.Services.AddOidcAuthentication(builder.Configuration);
builder.Services.AddRolePolicies();
builder.Services.AddDatabase(builder.Configuration);
builder.Services.AddHttpClient<IUserDirectory, KeycloakUserDirectory>();
builder.Services.AddRateLimits();
builder.Services.AddValidation();
// Enums are sent as names. Numbers are rejected, so values outside the enum can't slip through.
builder.Services.ConfigureHttpJsonOptions(options =>
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter(allowIntegerValues: false)));

var app = builder.Build();

app.UseSecurityHeaders();
app.UseStaticFiles();
app.UseCsrfHeaderCheck();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapAuthEndpoints();
app.MapGet("/api/me", CurrentUser.Get);
app.MapFindingEndpoints();
app.MapReportEndpoints();
app.MapDashboardEndpoints();
app.MapAuditEndpoints();

// The fallback policy challenges anonymous callers first. Signed-in callers get 404 for unknown API routes.
app.Map("/api/{**path}", () => Results.NotFound());
app.MapFallbackToFile("index.html").AllowAnonymous();

app.Run();
