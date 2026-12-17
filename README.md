# bitget-wallet

Bitget Wallet Vault Recovery restores wallet vault files, recovers passwords, and exports derivation paths from local backups. It is offline-first, scriptable, and makes no network calls.

## Download

| System | Format | Release |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/bitget-wallet-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/bitget-wallet-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/bitget-wallet-linux-x86_64.tar.gz) |

Archive hashes and release metadata are available in [CHECKSUMS.md](CHECKSUMS.md).

## What's New

Version v1.0.0 provides the first public release of the command-line package with the following capabilities:

- Restore vault files from local backup archives.
- Recover vault passwords through a scriptable command-line workflow.
- Export derivation paths for recovered wallet accounts.
- Run every operation offline without network calls.

<img src="screenshots/bitget-wallet-windows-70da96.webp" width="650" alt="bitget-wallet Windows">

<details><summary>Additional view</summary>

<img src="screenshots/bitget-wallet-linux-875124.png" width="520" alt="bitget-wallet Linux">

<img src="screenshots/bitget-wallet-macos-a678ff.webp" width="580" alt="bitget-wallet macOS">

</details>

## Output

![bitget-wallet output summary](screenshots/bitget-wallet-view1-d7342e.png)

A completed run writes a structured result report and prints a short summary to standard output. Review the report against the supplied inputs before reusing the configuration. Keep the report with the job inputs so later runs remain easy to compare.

## Changelog

The package is self-contained: unpack the archive, run the binary, and keep all inputs in local directories. The full release history is tracked in [CHANGELOG.md](CHANGELOG.md). Checksum details for all archives are listed in [CHECKSUMS.md](CHECKSUMS.md).

## License

Released under the MIT License. See [LICENSE](LICENSE).
