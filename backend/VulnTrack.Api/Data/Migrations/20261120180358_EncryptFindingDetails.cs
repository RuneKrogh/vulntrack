using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace VulnTrack.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class EncryptFindingDetails : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // The application holds the key. Keep the old values until DatabaseMigrator
            // has encrypted every row and can remove both columns in the same transaction.
            migrationBuilder.Sql("""
                ALTER TABLE "Findings" RENAME COLUMN "Description" TO "LegacyDescription";
                ALTER TABLE "Findings" RENAME COLUMN "ReporterEmail" TO "LegacyReporterEmail";
                ALTER TABLE "Findings"
                    ADD COLUMN "EncryptedDataKey" bytea,
                    ADD COLUMN "EncryptedDescription" bytea,
                    ADD COLUMN "EncryptedReporterEmail" bytea;
                """);
        }

        protected override void Down(MigrationBuilder migrationBuilder) =>
            throw new NotSupportedException("Restore the pre-encryption backup to return to the previous schema.");
    }
}
