# Office visual preview library selection — 2026-10-14

User requirement: preserve document appearance, keep normal processing in memory, retain Hello and local-only preview. Do not use temporary plaintext files or open external Office. This is a proposal pending license acquisition; no Office rendering package was installed or enabled.

Preferred candidate: Syncfusion Essential Studio Document SDK, specifically DocIORenderer.Net.Core and XlsIORenderer.Net.Core. Proposed path: bounded input memory stream -> DOCX/XLSX-to-PDF memory stream -> existing Windows PDF raster renderer -> modal WebView2 memory responses. This avoids a second viewer and its save/print/editor surfaces. The official examples demonstrate stream-based document/PDF APIs; API availability alone does not prove every dependency avoids caches/network/disk. Validate that behavior on licensed builds with representative files and instrumentation before claiming memory-only compliance. Preserve archive expansion/resource limits, disable external resource resolution and do not run macros.

Official references checked 2026-10-14:
- Word stream-to-PDF example: https://help.syncfusion.com/document-processing/word/conversions/word-to-pdf/net/convert-word-document-to-pdf-in-maui
- Excel converter and MemoryStream output: https://help.syncfusion.com/document-processing/excel/conversions/excel-to-pdf/net/convert-excel-to-pdf-in-asp-net-core
- SDK licensing and unlicensed/trial watermarks: https://help.syncfusion.com/document-processing/licensing/overview
- Edition/version-specific keys: https://help.syncfusion.com/document-processing/licensing/how-to-generate
- Community eligibility and registration: https://www.syncfusion.com/products/communitylicense

Community License is conditional, not an open-source license. The vendor currently lists gross annual revenue below USD 1 million, <=5 developers, <=10 total employees and additional funding/organization/IP restrictions. Registration and vendor validation are required. Individual dissertation use is not automatically proof of eligibility, particularly when a university/other entity owns IP. Obtain the correct Document SDK edition/version license through the user's account. Do not put license secrets in chat or Git. Without a valid license, output may contain trial watermarks; do not silently ship that mode.

Alternative: Aspose.Words + Aspose.Cells, also commercial stream-capable libraries. Aspose.Words evaluation adds watermarks and document limits (https://docs.aspose.com/words/net/licensing/). It does not remove the licensing dependency, so it is not the preferred default for this research copy.

Acceptance before enabling Office visual mode: confirm valid license and supported package version; implement adapters against Application contracts; compare fonts, page breaks, tables, images, charts and Excel print areas using actual documents; check external relationships/network/file activity; enforce conversion/render budgets and cleanup; preserve Hello/late-result tests. No promise of pixel-identical Microsoft Office output from an independent renderer. Until then DOCX/XLSX use the existing explicit text preview, while ordinary PDF already displays original page appearance.
