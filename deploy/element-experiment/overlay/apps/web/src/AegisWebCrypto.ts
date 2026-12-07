// Wire-compatible v3 container. Only standard WebCrypto primitives; KMS never receives plaintext/DEK.
import { bytes, encode, hash, url64, un64, webRequest, authorizeWebAction, pinRecipient, localRecipient, webGeneration } from "./AegisWebAccess";
import type { AegisPolicy, AegisPrepared, AegisDescriptor } from "./AegisAttachments";
const MAX=33554432, MAXC=33537988;
const decoder=new TextDecoder("utf-8",{fatal:true});
export const types: Record<string,string>={txt:"text/plain",pdf:"application/pdf",docx:"application/vnd.openxmlformats-officedocument.wordprocessingml.document",xlsx:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"};
const digest=(s: unknown): s is string=>typeof s==="string"&&/^[A-Za-z0-9_-]{43}$/.test(s)&&url64(un64(s))===s;
const opaque=(s: unknown): s is string=>typeof s==="string"&&/^[\x21-\x7e]{1,128}$/.test(s);
export function join(...parts: Uint8Array[]): Uint8Array {const out=new Uint8Array(parts.reduce((s,p)=>s+p.length,0));let i=0;for(const p of parts){out.set(p,i);i+=p.length;}return out;}
function nameValid(name: string): boolean {return !!name.trim()&&name!=="."&&name!==".."&&name===name.normalize("NFC")&&!/[\x00-\x1f\x7f/\\:]/.test(name)&&encode(name).length<=255;}
export function innerPayload(name: string, content: Uint8Array): Uint8Array {
 const type=types[name.split(".").pop()!.toLowerCase()];if(!nameValid(name)||!type||!content.length||content.length>MAX-32768)throw new Error("Непідтримуваний документ");if(type===types.txt)decoder.decode(content);
 const n=encode(name),m=encode(type),prefix=new Uint8Array(15),nv=new DataView(prefix.buffer);prefix.set(encode("AEGIS-INNER\0"));prefix[12]=1;nv.setUint16(13,n.length);
 const ml=new Uint8Array(2);new DataView(ml.buffer).setUint16(0,m.length);const len=new Uint8Array(8);new DataView(len.buffer).setBigUint64(0,BigInt(content.length));return join(prefix,n,ml,m,len,content);
}
export function readInner(p: Uint8Array): {name:string;content:Uint8Array} {
 if(p.length<27||decoder.decode(p.subarray(0,12))!=="AEGIS-INNER\0"||p[12]!==1)throw new Error("Некоректний вміст документа");const v=new DataView(p.buffer,p.byteOffset,p.byteLength);let i=13;const n=v.getUint16(i);i+=2;if(n<1||n>255||i+n+2>p.length)throw new Error("Некоректне ім’я документа");const name=decoder.decode(p.subarray(i,i+n));i+=n;const m=v.getUint16(i);i+=2;if(m<1||m>128||i+m+8>p.length)throw new Error("Некоректний тип документа");const mime=decoder.decode(p.subarray(i,i+m));i+=m;const length=v.getBigUint64(i);i+=8;
 if(!nameValid(name)||mime!==types[name.split(".").pop()!.toLowerCase()]||length!==BigInt(p.length-i)||!length)throw new Error("Пошкоджений документ");const content=p.slice(i);if(mime===types.txt)decoder.decode(content);return {name,content};
}
interface Header { formatVersion: number;documentId:string;grantReference:string;contentEncryption:string;payloadSchema:number;policyDigest:string;registrationContextDigest:string;plaintextLength:number;createdAt:string; }
interface Registration extends Header { registrationId:string;wrappingKeyId:string;wrappingAlgorithm:string;wrappingPublicKey:string;expiresAt:string; }
const fields=["formatVersion","documentId","grantReference","contentEncryption","payloadSchema","policyDigest","registrationContextDigest","plaintextLength","createdAt"];
function validHeader(h: Header,length:number): boolean {return h.formatVersion===3&&h.contentEncryption==="AES-256-GCM"&&h.payloadSchema===1&&opaque(h.documentId)&&opaque(h.grantReference)&&digest(h.policyDigest)&&digest(h.registrationContextDigest)&&h.plaintextLength===length&&typeof h.createdAt==="string"&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(h.createdAt)&&Number.isFinite(Date.parse(h.createdAt))&&new Date(h.createdAt).toISOString()===h.createdAt;}
function binding(h: Pick<Header,"documentId"|"grantReference"|"policyDigest"|"registrationContextDigest">): Promise<Uint8Array> {return hash(encode("Aegis.Recipient.v1\n"+h.documentId+"\n"+h.grantReference+"\n"+h.policyDigest+"\n"+h.registrationContextDigest));}
export function packageContext(h: Header,length:number): {prefix:Uint8Array;header:Uint8Array;aad:Uint8Array} {
 if(!Number.isInteger(length)||length<1||length>MAXC||!validHeader(h,length))throw new Error("Некоректні параметри пакета");const header=encode(JSON.stringify(h));if(header.length>16384)throw new Error("Завеликий заголовок");const prefix=new Uint8Array(32),v=new DataView(prefix.buffer);prefix.set(encode("AEGISV3\0"));v.setUint16(8,3);v.setUint32(12,header.length);v.setBigUint64(16,BigInt(length));prefix[24]=12;prefix[25]=16;return {prefix,header,aad:join(encode("AEGIS-PACKAGE-V3\0"),prefix,header)};
}
export function parsePackage(p: Uint8Array): {h:Header;aad:Uint8Array;nonce:Uint8Array;encrypted:Uint8Array} {
 if(p.length<62||p.length>MAX)throw new Error("Некоректний розмір пакета");const v=new DataView(p.buffer,p.byteOffset,p.byteLength),hl=v.getUint32(12),cl=v.getBigUint64(16);
 if(decoder.decode(p.subarray(0,8))!=="AEGISV3\0"||v.getUint16(8)!==3||v.getUint16(10)!==0||hl<1||hl>16384||cl<1||cl>BigInt(MAXC)||p[24]!==12||p[25]!==16||p.subarray(26,32).some(x=>x!==0)||BigInt(p.length)!==BigInt(32+hl+28)+cl)throw new Error("Некоректна структура пакета");
 const raw=decoder.decode(p.subarray(32,32+hl)),h=JSON.parse(raw) as Header;
 // Flat primitive header: reject escaped duplicate keys as well as unknown/nested fields.
 const names=Array.from(raw.matchAll(/[,{]\s*("(?:[^"\\]|\\.)*")\s*:/g),m=>JSON.parse(m[1]) as string);
 if(names.length!==9||new Set(names).size!==9||names.some(n=>!fields.includes(n))||Object.keys(h).length!==9||!validHeader(h,Number(cl)))throw new Error("Некоректний заголовок пакета");
 return {h,aad:join(encode("AEGIS-PACKAGE-V3\0"),p.subarray(0,32+hl)),nonce:p.slice(32+hl,44+hl),encrypted:p.slice(44+hl)};
}
export async function prepareWeb(file: File,senderId:string,recipientId:string,policy:AegisPolicy): Promise<AegisPrepared> {
 const generation=webGeneration();await authorizeWebAction();const source=new Uint8Array(await file.arrayBuffer());let inner:Uint8Array|undefined,rawKey:Uint8Array|undefined;
 try {
 inner=innerPayload(file.name,source);const r=await webRequest<Registration>("/kms/v1/documents/registrations",{recipientId,packageVersion:3,contentType:types[file.name.split(".").pop()!.toLowerCase()],ciphertextLength:inner.length,expiresAt:new Date(Date.now()+policy.ttlMinutes*60000).toISOString(),oneOpen:policy.oneOpen,operationId:crypto.randomUUID(),timeToLiveSeconds:policy.ttlMinutes*60});
 if(r.wrappingAlgorithm!=="RSA-OAEP-256-RECIPIENT"||!digest(r.wrappingKeyId))throw new Error("Непідтримуваний ключ одержувача");const publicBytes=un64(r.wrappingPublicKey);if(url64(await hash(publicBytes))!==r.wrappingKeyId)throw new Error("Підмінений ключ одержувача");await pinRecipient(recipientId,r.wrappingKeyId);
 const h:Header={formatVersion:3,documentId:r.documentId,grantReference:r.grantReference,contentEncryption:"AES-256-GCM",payloadSchema:1,policyDigest:r.policyDigest,registrationContextDigest:r.registrationContextDigest,plaintextLength:inner.length,createdAt:new Date(r.createdAt).toISOString()};const ctx=packageContext(h,inner.length);
 rawKey=crypto.getRandomValues(new Uint8Array(32));const nonce=crypto.getRandomValues(new Uint8Array(12)),dek=await crypto.subtle.importKey("raw",bytes(rawKey),"AES-GCM",false,["encrypt"]);
 const encrypted=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:bytes(nonce),additionalData:bytes(ctx.aad),tagLength:128},dek,bytes(inner)));
 const publicKey=await crypto.subtle.importKey("spki",bytes(publicBytes),{name:"RSA-OAEP",hash:"SHA-256"},false,["encrypt"]);
 const material=join(rawKey,await binding(h));let wrapped:ArrayBuffer;try{wrapped=await crypto.subtle.encrypt("RSA-OAEP",publicKey,bytes(material));}finally{material.fill(0);}
 const p=join(ctx.prefix,ctx.header,nonce,encrypted),packageDigest=url64(await hash(p));
 await webRequest("/kms/v1/documents/registrations/complete",{registrationId:r.registrationId,documentId:r.documentId,grantReference:r.grantReference,wrappingKeyId:r.wrappingKeyId,wrappingAlgorithm:r.wrappingAlgorithm,wrappedDataKey:url64(new Uint8Array(wrapped)),packageDigest,aadDigest:url64(await hash(ctx.aad)),policyDigest:r.policyDigest,operationId:crypto.randomUUID()});
 if(generation!==webGeneration())throw new Error("Обліковий запис змінився");
 return {file:new File([bytes(p)],r.documentId+".aegis",{type:"application/octet-stream"}),descriptor:{documentId:r.documentId,grantReference:r.grantReference,policyDigest:r.policyDigest,registrationContextDigest:r.registrationContextDigest,packageDigest,confirmationOperationId:crypto.randomUUID(),revokeOperationId:crypto.randomUUID()},senderId,recipientId};
 } finally {source.fill(0);inner?.fill(0);rawKey?.fill(0);}
}
const openOperations=new Map<string,{id:string;at:number}>();
export async function openWebPackage(p: Uint8Array): Promise<{name:string;content:Uint8Array}> {
 const parsed=parsePackage(p),generation=webGeneration(),packageDigest=url64(await hash(p));await authorizeWebAction();const local=localRecipient();
 const now=Date.now();for(const [k,v] of openOperations)if(now-v.at>60000)openOperations.delete(k);let op=openOperations.get(packageDigest);if(!op){op={id:crypto.randomUUID(),at:now};openOperations.set(packageDigest,op);}
 const release=await webRequest<{releaseMaterial:string;wrappingKeyId:string;wrappingAlgorithm:string;expiresAt:string}>("/kms/v1/documents/authorize-open",{documentId:parsed.h.documentId,grantReference:parsed.h.grantReference,packageDigest,policyDigest:parsed.h.policyDigest,registrationContextDigest:parsed.h.registrationContextDigest,operationId:op.id});
 if(release.wrappingKeyId!==local.id||release.wrappingAlgorithm!=="RSA-OAEP-256-RECIPIENT"||Date.parse(release.expiresAt)<=Date.now())throw new Error("Видача ключа не відповідає цьому пристрою");
 let material:Uint8Array|undefined,plain:Uint8Array|undefined;try{material=new Uint8Array(await crypto.subtle.decrypt("RSA-OAEP",local.key,bytes(un64(release.releaseMaterial))));const bound=await binding(parsed.h);if(material.length!==64||material.subarray(32).some((v,i)=>v!==bound[i]))throw new Error("Ключ належить іншому документу");
 const dek=await crypto.subtle.importKey("raw",bytes(material.subarray(0,32)),"AES-GCM",false,["decrypt"]);plain=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:bytes(parsed.nonce),additionalData:bytes(parsed.aad),tagLength:128},dek,bytes(parsed.encrypted)));if(generation!==webGeneration())throw new Error("Обліковий запис змінився");const result=readInner(plain);openOperations.delete(packageDigest);return result;
 }finally{material?.fill(0);plain?.fill(0);}
}
export async function webDocumentAction(d:AegisDescriptor,action:"confirm"|"revoke"|"status",eventId?:string):Promise<any> {
 if(action==="status")return webRequest("/kms/v1/documents/"+encodeURIComponent(d.documentId)+"/status");
 if(action==="revoke"){await authorizeWebAction();return webRequest("/kms/v1/documents/revoke",{documentId:d.documentId,reasonCategory:"sender_revoked",operationId:d.revokeOperationId??crypto.randomUUID()});}
 return webRequest("/kms/v1/documents/delivery/confirm",{documentId:d.documentId,grantReference:d.grantReference,referenceOrFailureCategory:eventId,operationId:d.confirmationOperationId??crypto.randomUUID()});
}
