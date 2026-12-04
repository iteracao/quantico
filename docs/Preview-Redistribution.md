# QUANTICO preview redistribution record

## Verified candidate inputs

| Component | Evidence and candidate handling |
| --- | --- |
| QUANTICO | The existing MIT text and corporate attribution are retained. The candidate version is 1.1.0-preview.1. |
| Microsoft .NET apphost | Packaging resolves the apphost template selected by MSBuild and compares its SHA-256 with the corresponding Microsoft.NETCore.App.Host.win-x64 NuGet package. The package's MIT text and third-party notices accompany each archive. The SDK installation-level terms are not substituted for the apphost package licence. |
| Microsoft .NET runtime | The self-contained dependency manifest identifies the exact runtime pack. Its licence and notices accompany the runtime. Framework-dependent packages require an independently installed runtime. |
| Avalonia 12.1.4 | The MIT documentation and pinned [upstream NOTICE](https://github.com/AvaloniaUI/Avalonia/blob/12.1.4/NOTICE.md) are included. |
| SkiaSharp 3.119.4 and HarfBuzzSharp 8.3.1.3 | The installed Windows NuGet packages each carry an identical THIRD-PARTY-NOTICES.txt. The packaging filter now copies this upstream file from each package. Native Skia and HarfBuzz terms remain included and known linked or enabled third-party components have source-pinned supplemental texts. The SkiaSharp [Windows build recipe](https://github.com/mono/SkiaSharp/blob/f568ac94dd768ef9a2f593537cfde2dd0d348ef5/native/windows/build.cake) explicitly enables DNG and PIEX and requests in-tree codecs. |
| Avalonia ANGLE 2.1.27548.20260419 | The package-level BSD text is included. The [pinned x64 recipe](https://github.com/AvaloniaUI/angle/blob/1c89805903c1482166356d3b950d474973180e61/.github/workflows/build.yml), [build graph](https://github.com/AvaloniaUI/angle/blob/1c89805903c1482166356d3b950d474973180e61/BUILD.gn) and [DEPS](https://github.com/AvaloniaUI/angle/blob/1c89805903c1482166356d3b950d474973180e61/DEPS) identify third-party code beyond the wrapper. Supplemental texts include xxHash, ASTC Encoder, RapidJSON, Abseil and Chromium zlib. |
| D-Bus and MicroCom | The pinned upstream MIT notices are retained in Desktop-Licenses.md. |
| OpenSSL | Optional independent installation. It is not included in the release archives. |

## Publication gate

The native package-level licence texts and known source dependencies are documented. The available Windows NuGet metadata, build recipes and notices do not yet establish a complete binary-to-notice mapping for the shipped ANGLE and Skia assets. ANGLE ships a wrapper licence without a complete binary-specific component notice set. The shared SkiaSharp notice file is platform-wide and contains optional projects as well as shipped components. It cannot establish exact Windows x64 linkage on its own.

Before public binary publication, obtain maintainers' binary-specific dependency and notice inventories or reconcile the Windows x64 build graphs and linked inputs against the binary versions being shipped. Confirm any component-specific notice or downstream redistribution obligations, including DNG attribution and any third-party code in the native toolchain outputs. This remaining review blocks publication of the four-archive release. It does not change the QUANTICO MIT licence or establish that any dependency is non-redistributable.
