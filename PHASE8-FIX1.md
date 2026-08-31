# Phase 8 Fix 1

This update fixes the Visual Studio 2019 build errors reported in the first Phase 8 package.

## Fixed

1. `CS0160` in `KerioPhase8PersistentTunnel.cs`
   - `EndOfStreamException` derives from `IOException`.
   - The specific `EndOfStreamException` catch must therefore appear before the general `IOException` catch.

2. Duplicate `wintun.dll` project warning
   - Removed the two linked `None` items that both appeared in the VS project system with the same link name.
   - The correct architecture DLL is now copied with an MSBuild `AfterTargets=Build` target.
   - x64 uses `vendor\wintun\bin\amd64\wintun.dll`.
   - x86 and ARM64-Emulated use `vendor\wintun\bin\x86\wintun.dll`.

3. `CS0006 KnightVPN.Protocol.dll could not be found`
   - These were cascade errors caused by the `CS0160` failure in KnightVPN.Protocol. Fixing the protocol project removes them.

## Build

Run `Prepare-Wintun.cmd`, open `KnightVPN-4090-VS2019.sln`, select `Release | x64`, then `Rebuild Solution`.
