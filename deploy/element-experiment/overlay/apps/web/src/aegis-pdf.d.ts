// Browser-only PDF.js entry; do not import Node canvas declarations into Element.
declare module "pdfjs-dist/build/pdf.mjs" {
 export const GlobalWorkerOptions: {workerSrc:string};
 export function getDocument(options:{data:ArrayBuffer;isEvalSupported:boolean;enableXfa:boolean;disableAutoFetch:boolean;disableStream:boolean;useSystemFonts:boolean}): {
  destroy():Promise<void>;
  promise:Promise<{numPages:number;getPage(index:number):Promise<{getViewport(options:{scale:number}):{width:number;height:number};render(options:{canvasContext:CanvasRenderingContext2D;viewport:{width:number;height:number}}):{promise:Promise<void>};cleanup():void}>}>;
 };
}
