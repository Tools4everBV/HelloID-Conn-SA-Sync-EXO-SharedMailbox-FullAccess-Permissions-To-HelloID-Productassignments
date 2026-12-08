# Change Log

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com), and this project adheres to [Semantic Versioning](https://semver.org).

## [1.3.0] - 08-12-2026

### Added
- Test run (`$testRun`, `$testRunProducts`, `$testRunMaxProducts`) to limit the run to a few products and log every planned change.
- Safety thresholds (`$grantThreshold`, `$revokeThreshold`): the run is blocked when the number of planned grants or revokes reaches the threshold.
- `$onlyEnabledProducts` and `$checkProductActions` settings.

### Changed
- Restructured to the standard task layout: a single try/catch with an action message, `Write-StatusMessage` and `Write-SummaryMessage` logging, and one result message.
- Performance: productassignments, HelloID users and Exchange Online users are indexed in hashtables, and the Full Access permissions are only queried for the shared mailboxes that are linked to a product in scope.
- `$dryRun` now defaults to `$true`. Set it to `$false` to actually grant and revoke productassignments.
- `$onlyEnabledProducts` defaults to `$true`: productassignments of disabled products are no longer granted or revoked.
- Failing to connect to Exchange Online now stops the run with a failed result instead of continuing.

### Fixed
- Products without an existing shared mailbox, or with an invalid SKU, are skipped (and logged), so productassignments are never revoked because of a missing mailbox. Previously an invalid SKU aborted the whole run.
- Products of which the Full Access permissions could not be queried are skipped instead of aborting the run.
- Soft-deleted HelloID users and returned productassignments are ignored.
- Duplicate dry-run status message for revokes (the second message is now the summary).
- Users without a HelloID user were not skipped when verbose logging was disabled (`continue` inside the verbose-only block).
- Errors during granting and revoking are now always logged, not only with verbose logging.
- `Connect-ExchangeOnline` used the undefined variable `$commands`; it now uses `$exchangeOnlineCommands`.

## [1.2.2] - 23-11-2026

### Added
- README: added best practice synchronization frequency warning. Run once; if scheduled, maximum once per month.

## [1.2.1] - 04-05-2026
### Changed
- Variables on top are now also replace to certificate based.

## [1.2.0] - 04-05-2026

### Changed
- Authentication to certificate based.

## [1.1.1] - 28-05-2025

### Changed
- Fixes after implementation
- fix: verbose loging -eq true to write-verbose

## [1.0.0] - 18-04-2025
This is the first official release of _HelloID-Conn-SA-Sync-EXO-SharedMailbox-FullAccess-Permissions-To-HelloID-Productassignments_.