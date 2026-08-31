# Build KnightVPN Phase 15 with Visual Studio 2019

Requirements:

- Visual Studio 2019 with .NET desktop development / .NET Framework 4.7.2 targeting pack
- Inno Setup 6 only if you want to build the installer
- Administrator rights only for installing/removing the Windows service, not for running the GUI

## Build

1. Run `Prepare-Wintun.cmd` once. It downloads the official Wintun 0.14.1 package and prepares the x86 userspace DLL used by the Any CPU / Prefer32Bit package.
2. Open `KnightVPN-4090-VS2019.sln`.
3. Select `Release | Any CPU`.
4. Choose **Build > Rebuild Solution**.

Expected result:

```
4 succeeded
0 failed
0 skipped
```

Projects:

- KnightVPN.Protocol
- KnightVPN.Probe
- KnightVPN.Service
- KnightVPN.Client

You can also run `Build-Release-AnyCPU.cmd`.

## Test from source

After building Release, run `Install-Service.cmd` as Administrator. It installs the service from:

```
src\KnightVPN.Service\bin\Release\KnightVPN.Service.exe
```

Then run the client normally from:

```
src\KnightVPN.Client\bin\Release\KnightVPN.Client.exe
```

The client manifest is `asInvoker`, so no UAC prompt is expected.

To remove the source-build service, run `Uninstall-Service.cmd` as Administrator.

## Installer

Run `Build-Installer.cmd` after a successful Release build. Inno Setup output:

```
installer\output\KnightVPN-Setup-0.15.0.exe
```

The installer installs/starts `KnightVPNService` automatically and launches the GUI as the original non-elevated user.
