import JSZip from "jszip";
import { bytes, isAegisWeb, webGeneration, authorizeWebAction } from "./AegisWebAccess";
import { openWebPackage } from "./AegisWebCrypto";
let closeActive: (()=>void)|undefined;
window.addEventListener("aegis-close-preview",()=>closeActive?.());
const utf8=new TextDecoder("utf-8",{fatal:true});
function xml(text:string): XMLDocument {if(/<!DOCTYPE|<!ENTITY/i.test(text))throw new Error("Небезпечний XML");const d=new DOMParser().parseFromString(text,"application/xml");if(d.querySelector("parsererror"))throw new Error("Пошкоджений XML");return d;}
async function office(data:Uint8Array,ext:string):Promise<string> {
 const z=await JSZip.loadAsync(bytes(data));const entries=Object.values(z.files);if(entries.length>2048)throw new Error("Забагато частин документа");let total=0;
 for(const f of entries){const size=(f as unknown as {_data?:{uncompressedSize:number}})._data?.uncompressedSize??(f.dir?0:NaN);if(!Number.isSafeInteger(size)||size<0)throw new Error("Некоректний ZIP-каталог");total+=size;if(size>16*1024*1024||total>64*1024*1024)throw new Error("Завеликий розпакований документ");}
 async function part(name:string):Promise<XMLDocument|undefined>{const f=z.file(name);if(!f)return;const p=await f.async("uint8array");try{if(p.length>16*1024*1024)throw new Error("Завелика частина документа");return xml(utf8.decode(p));}finally{p.fill(0);}}
 let text="";const add=(s:string):void=>{text+=s;if(text.length>2000000)throw new Error("Перевищено обсяг текстового перегляду");};
 if(ext==="docx"){const d=await part("word/document.xml");if(!d)throw new Error("Пошкоджений Word");for(const p of Array.from(d.getElementsByTagNameNS("*","p")))add(Array.from(p.getElementsByTagNameNS("*","t"),t=>t.textContent??"").join("")+"\n");}
 else {const shared=await part("xl/sharedStrings.xml"),strings=shared?Array.from(shared.getElementsByTagNameNS("*","si"),s=>Array.from(s.getElementsByTagNameNS("*","t"),t=>t.textContent??"").join("")):[];let cells=0;
 for(const path of Object.keys(z.files).filter(n=>/^xl\/worksheets\/sheet\d+\.xml$/.test(n)).sort()){const d=await part(path);if(!d)continue;add(path.split("/").pop()+"\n");for(const row of Array.from(d.getElementsByTagNameNS("*","row"))){const values=[];for(const c of Array.from(row.getElementsByTagNameNS("*","c"))){if(++cells>100000)throw new Error("Забагато комірок");const v=c.getElementsByTagNameNS("*","v")[0]?.textContent??"";values.push(c.getAttribute("t")==="s"?(strings[Number(v)]??""):c.getAttribute("t")==="inlineStr"?(c.getElementsByTagNameNS("*","t")[0]?.textContent??""):v);}add(values.join("\t")+"\n");}}
 }
 return text||"Документ не містить тексту для перегляду.";
}
export async function previewWeb(blob:Blob,name:string,verified=false):Promise<void> {
 if(!isAegisWeb())return;
 const blobName=name;closeActive?.();const generation=webGeneration();let closed=false,data:Uint8Array|undefined,cleanupPdf:(()=>Promise<void>)|undefined;
 const dialog=document.createElement("dialog");dialog.setAttribute("aria-label","Перегляд документа Aegis");dialog.style.cssText="width:min(1100px,94vw);height:90vh;border:1px solid #b9c9dc;border-radius:16px;background:#fff;color:#172b40;padding:20px;overflow:auto";
 const header=document.createElement("div");header.style.cssText="display:flex;justify-content:space-between;gap:20px;position:sticky;top:0;background:white;padding-bottom:12px;z-index:1";
 const title=document.createElement("strong");title.textContent=name;const button=document.createElement("button");button.textContent="Закрити перегляд";button.style.cssText="padding:10px;border-radius:8px;cursor:pointer";header.append(title,button);
 const body=document.createElement("div");body.textContent="Готуємо перегляд…";dialog.append(header,body);document.body.append(dialog);dialog.showModal();
 const close=():void=>{if(closed)return;closed=true;data?.fill(0);for(const canvas of Array.from(body.querySelectorAll("canvas"))){canvas.getContext("2d")?.clearRect(0,0,canvas.width,canvas.height);canvas.width=0;canvas.height=0;}body.replaceChildren();dialog.close();dialog.remove();void cleanupPdf?.();if(closeActive===close)closeActive=undefined;};
 closeActive=close;button.onclick=close;dialog.addEventListener("cancel",e=>{e.preventDefault();close();});
 try {
 if(blob.size<=0||blob.size>33554432)throw new Error("Розмір документа має бути до 32 МіБ");data=new Uint8Array(await blob.arrayBuffer());if(closed||generation!==webGeneration())return;
 if(/\.aegis$/i.test(name)){const result=await openWebPackage(data);data.fill(0);data=result.content;name=result.name;title.textContent=name;}
 if(!/\.aegis$/i.test(blobName)&&!verified)await authorizeWebAction();
 if(closed||generation!==webGeneration())return;const ext=name.split(".").pop()?.toLowerCase();body.replaceChildren();
 if(ext==="pdf"){
 const pdfjs=await import("pdfjs-dist/build/pdf.mjs");pdfjs.GlobalWorkerOptions.workerSrc="/aegis-pdf.worker.mjs";
 const task=pdfjs.getDocument({data:bytes(data),isEvalSupported:false,enableXfa:false,disableAutoFetch:true,disableStream:true,useSystemFonts:true});cleanupPdf=()=>task.destroy();const pdf=await task.promise;if(pdf.numPages>500)throw new Error("PDF містить понад 500 сторінок");let pixels=0;
 for(let i=1;i<=pdf.numPages;i++){if(closed||generation!==webGeneration())return;const page=await pdf.getPage(i),original=page.getViewport({scale:1}),view=page.getViewport({scale:Math.min(1400/original.width,2)});pixels+=Math.ceil(view.width)*Math.ceil(view.height);if(view.height>10000||pixels>120000000)throw new Error("Перевищено обсяг PDF-перегляду");const canvas=document.createElement("canvas");canvas.width=Math.ceil(view.width);canvas.height=Math.ceil(view.height);canvas.style.cssText="max-width:100%;display:block;margin:0 auto 16px";body.append(canvas);const ctx=canvas.getContext("2d");if(!ctx)throw new Error("Canvas недоступний");await page.render({canvasContext:ctx,viewport:view}).promise;page.cleanup();}
 }else if(ext==="txt"||ext==="docx"||ext==="xlsx"){
 const text=ext==="txt"?utf8.decode(data):await office(data,ext);if(text.length>2000000)throw new Error("Перевищено обсяг текстового перегляду");if(closed||generation!==webGeneration())return;const pre=document.createElement("pre");pre.style.cssText="white-space:pre-wrap;overflow-wrap:anywhere;font:15px/1.6 monospace";pre.textContent=text;body.append(pre);
 }else throw new Error("Перегляд доступний для TXT, PDF, DOCX та XLSX. Збереження вкладень у цьому клієнті вимкнене.");
 }catch(e){if(!closed){body.replaceChildren();body.textContent=e instanceof Error?e.message:"Не вдалося відкрити документ";}}
 finally {data?.fill(0);if(closed||generation!==webGeneration())close();}
}
