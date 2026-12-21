using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using VulnTrack.Api.Audit;
using VulnTrack.Api.Findings;
using VulnTrack.Api.Security;

namespace VulnTrack.Api.Data;

public static class DatabaseSetup
{
    public static IServiceCollection AddDatabase(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddHttpContextAccessor();
        services.AddScoped<IAuditActor, HttpAuditActor>();

        // Without a valid key the app doesn't start, so findings are never stored without encryption.
        services.AddOptions<EncryptionOptions>()
            .Bind(configuration.GetSection("Encryption"))
            .Validate(options => FieldEncryption.IsValidKey(options.Key), FieldEncryption.InvalidKeyMessage)
            .ValidateOnStart();
        services.AddSingleton<FieldEncryption>();
        services.AddSingleton<FindingDecryption>();

        services.AddDbContext<AppDbContext>((provider, options) => options
            .UseNpgsql(configuration.GetConnectionString("Default"))
            .AddInterceptors(provider.GetRequiredService<FindingDecryption>()));
        services.AddHostedService<DatabaseMigrator>();
        return services;
    }
}

// Applies pending migrations at startup, so `docker compose up` gives a ready database.
public sealed class DatabaseMigrator(IServiceScopeFactory scopeFactory) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        // EF reads the migration history before it creates the history table, which logs a failed query
        // on an empty database. Creating the table first keeps real database errors the only ones in the log.
        await db.GetService<IHistoryRepository>().CreateIfNotExistsAsync(cancellationToken);
        await db.Database.MigrateAsync(cancellationToken);
        await EncryptExistingFindingsAsync(db, scope.ServiceProvider.GetRequiredService<FieldEncryption>(), cancellationToken);

        // Read one finding before accepting writes to catch a valid key from a different installation.
        await db.Findings.AsNoTracking().FirstOrDefaultAsync(cancellationToken);
    }

    private sealed record LegacyFinding(Guid Id, string LegacyDescription, string? LegacyReporterEmail);

    private static async Task EncryptExistingFindingsAsync(AppDbContext db, FieldEncryption encryption, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.Database.ExecuteSqlRawAsync("""LOCK TABLE "Findings" IN SHARE ROW EXCLUSIVE MODE""", ct);
        var pending = await db.Database.SqlQuery<bool>($"""
            SELECT EXISTS (SELECT FROM information_schema.columns
                WHERE table_schema = current_schema() AND table_name = 'Findings'
                AND column_name = 'LegacyDescription') AS "Value"
            """).SingleAsync(ct);

        if (pending)
        {
            var rows = await db.Database.SqlQuery<LegacyFinding>($"""
                SELECT "Id", "LegacyDescription", "LegacyReporterEmail" FROM "Findings"
                """).ToListAsync(ct);

            foreach (var row in rows)
            {
                var key = encryption.NewDataKey(row.Id);
                var description = encryption.Encrypt(key, row.Id, nameof(Finding.Description), row.LegacyDescription);
                var email = row.LegacyReporterEmail is null ? null :
                    encryption.Encrypt(key, row.Id, nameof(Finding.ReporterEmail), row.LegacyReporterEmail);

                await db.Database.ExecuteSqlAsync($"""
                    UPDATE "Findings" SET "EncryptedDataKey" = {key}, "EncryptedDescription" = {description},
                        "EncryptedReporterEmail" = {email}, "LegacyDescription" = '', "LegacyReporterEmail" = NULL
                    WHERE "Id" = {row.Id}
                    """, ct);
            }

            await db.Database.ExecuteSqlRawAsync("""
                ALTER TABLE "Findings"
                    ALTER COLUMN "EncryptedDataKey" SET NOT NULL,
                    ALTER COLUMN "EncryptedDescription" SET NOT NULL,
                    DROP COLUMN "LegacyDescription",
                    DROP COLUMN "LegacyReporterEmail"
                """, ct);
        }
        await transaction.CommitAsync(ct);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
