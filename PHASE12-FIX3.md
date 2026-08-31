# Phase 12 Fix 3 - Visual Studio Any CPU build mapping fix

## Problem

Visual Studio 2019 showed `Rebuild All: 0 succeeded, 0 failed, 3 skipped` while the solution toolbar was set to `Release | Any CPU`.

The generated `.sln` mapped the solution platform `Any CPU` to project platform text `AnyCPU` on the right-hand side of `ActiveCfg` / `Build.0`. Visual Studio's solution configuration uses the display platform name `Any CPU` there. Because the mapping did not match the project configuration as exposed by Visual Studio, all three projects could be treated as excluded/skipped.

## Fix

The solution now uses the canonical mappings for all three projects:

    Debug|Any CPU.ActiveCfg = Debug|Any CPU
    Debug|Any CPU.Build.0   = Debug|Any CPU
    Release|Any CPU.ActiveCfg = Release|Any CPU
    Release|Any CPU.Build.0   = Release|Any CPU

The project files remain `PlatformTarget=AnyCPU` with `Prefer32Bit=true` for the executable projects. This is intentional and is separate from the solution display name `Any CPU`.

## Recommended use

Extract this Fix 3 package to a new folder. Do not overwrite an already-open Fix 2 folder.

1. Close Visual Studio.
2. Extract Fix 3 to a new folder.
3. Run `Prepare-Wintun.cmd` if needed.
4. Open `KnightVPN-4090-VS2019.sln`.
5. Select `Release | Any CPU`.
6. Open `Build > Configuration Manager...` once and verify `Build` is checked for all three projects.
7. Run `Build > Rebuild Solution`.

Expected result:

    Rebuild All: 3 succeeded, 0 failed, 0 skipped

You can also run `Build-Release-AnyCPU.cmd`; it uses the same corrected solution mapping.
