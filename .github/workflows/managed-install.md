# Windows: RustDesk-managed Foundation Sunshine

Use `sunshine-windows-portable.zip` from the `windows-x64` workflow target (the default), or a Windows build configured with `-DSUNSHINE_RUSTDESK_MANAGED_ONLY=ON`. This build denies standalone startup even when moved or renamed. Only offline `--version` / `--version --json` and the RustDesk managed protocol are available. The `windows-x64-standalone` workflow target builds the separate native product; do not use it as the RustDesk companion.

1. Install the matching Windows x64 RustDesk build. As an administrator, extract the **contents** of the portable ZIP's `Sunshine` directory into the RustDesk installation directory (normally `C:\Program Files\RustDesk`). `sunshine.exe` must be beside `rustdesk.exe`; keep the bundled files in their relative locations.
2. Create an empty `config\sunshine.conf` if it does not exist. From an elevated PowerShell in the RustDesk installation directory:

   ```powershell
   New-Item -ItemType Directory -Path .\config -Force | Out-Null
   if (-not (Test-Path -LiteralPath .\config\sunshine.conf)) {
       New-Item -ItemType File -Path .\config\sunshine.conf | Out-Null
   }
   ```

   Do not overwrite an existing config, point the directory or file at a symlink/junction, or grant ordinary users write access to the installation tree. An empty config uses the managed stream's default bitrate.
3. Leave `sunshine.exe` stopped. RustDesk launches it on demand. The portable companion does not include the standalone Web UI, GUI, service, or portable install/uninstall scripts. It retains driver helpers, capture assets, and third-party notices; no helper needs to be run for managed startup. The managed commands do not migrate or remove existing Sunshine pairing state.

The managed installer can select a custom root on a fixed local drive. It records the absolute directory as a plain `REG_SZ` named `InstallLocation` in the 64-bit `HKLM\SOFTWARE\Kanademote\ManagedStream` key. Use the canonical installation directory without a trailing separator, junctions, or environment expansion. The registry chain, installation directories, and both executables must be protected from unprivileged writes and owned by Administrators, SYSTEM, or TrustedInstaller. The executables must be direct siblings named `rustdesk.exe` and `sunshine.exe`. An absent record permits the legacy Program Files location; a present but invalid record denies streaming. Elevated bitrate settings still use the protected Foundation executable's sibling `config` directory without relying on the registry record.
