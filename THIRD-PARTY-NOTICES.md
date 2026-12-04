# Third-party notices

QUANTICO source, shield artwork and the branding graphics are distributed under the project MIT License. Third-party components retain their own copyright and licence terms.

| Component | Use and redistribution |
| --- | --- |
| Microsoft .NET host and runtime | The Windows apphost accompanies portable executable builds. Self-contained packages additionally carry the .NET runtime and libraries. Portable distributions include the applicable upstream .NET licence and third-party notices. Framework-dependent installations use the separately installed runtime. |
| Avalonia, Avalonia Desktop, Fluent and MicroCom Runtime | Desktop UI and interop dependencies. The desktop archive carries the upstream MIT texts. |
| Avalonia ANGLE, SkiaSharp, HarfBuzzSharp and native assets | Desktop rendering and text shaping. The desktop archive retains license and notice files shipped by their resolved NuGet packages, including native dependencies. Windows packages carry the Windows native assets. |
| Tmds.DBus.Protocol | A transitive Avalonia dependency carried as a managed assembly in the Windows desktop archives. Its upstream MIT text is included with the desktop licence texts. |
| Avalonia.BuildServices | Build tooling. The dependency notice guide retains its upstream text. The application does not execute this tooling at runtime. |
| OpenSSL | Optional independent installation chosen by the user. QUANTICO invokes it for verification and launches an isolated worker for native controls. Neither its executable nor libraries are distributed in the QUANTICO archives. Consult the licence of the chosen distribution. |
| Windows and Segoe UI | Windows CNG, Schannel and system fonts are supplied by Windows and are accessed in place. QUANTICO does not redistribute those files. |

See [desktop licence texts](docs/Desktop-Licenses.md) for pinned upstream texts missing from the resolved NuGet packages, including D-Bus, native Skia and native HarfBuzz. The desktop ZIP includes an index for the resolved NuGet graph and copies upstream licence files as supplied. A licence inventory is not a legal determination. Before a public binary release, verify the upstream notices for the exact published dependency and runtime versions, including any bundled native third-party notices not individually identified in the package metadata.


## Preview candidate notices

The desktop package carries the [Avalonia 12.1.4 notice](docs/Avalonia-NOTICE.md), the Windows SkiaSharp and HarfBuzzSharp package notices, and [source-pinned supplemental native notices](docs/Native-Licenses.md). This product includes DNG technology under license by Adobe Systems Incorporated. The .NET apphost notices are obtained from the exact official NuGet host package after matching its apphost template to the SDK asset. The self-contained runtime notices are copied from the restored runtime pack.

The [preview redistribution record](docs/Preview-Redistribution.md) documents the Windows x64 redistribution decision and remaining linkage uncertainty. The desktop archives also include the exact Adobe DNG SDK, Chromium and LLVM terms identified during that review.
