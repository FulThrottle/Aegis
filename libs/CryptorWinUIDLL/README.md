# Windows Hello binary dependency

This is the unchanged prebuilt Windows Hello adapter already used by the original Aegis. Its DLL, PRI resource and dependency metadata were copied; its source project was not added to the solution.

Only Aegis.Infrastructure references the DLL through the repository-local HintPath. The source path and SHA-256 are recorded in `docs/validation/copy-source-manifest.json`.

The dependency uses the Windows/.NET runtime and SDK projections. The original WebView2 DLLs and old application bin/obj directories were not copied; current application packages are restored normally. Builds/tests validate assembly resolution, not real OS Windows Hello or deployment on another computer.
