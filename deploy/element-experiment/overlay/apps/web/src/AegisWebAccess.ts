import type { MatrixClient } from "matrix-js-sdk/src/matrix";
declare global { interface Window { aegisWeb?: boolean; } }
export const isAegisWeb = (): boolean => window.aegisWeb === true;
export const bytes = (a: Uint8Array): ArrayBuffer => Uint8Array.from(a).buffer;
export const encode = (s: string): Uint8Array => new TextEncoder().encode(s);
export const b64 = (a: Uint8Array): string => btoa(Array.from(a, x => String.fromCharCode(x)).join(""));
export const url64 = (a: Uint8Array): string => b64(a).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
export const un64 = (s: string): Uint8Array => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"=")), c=>c.charCodeAt(0));
export const hash = async (a: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest("SHA-256",bytes(a)));
interface LocalKeys { account: string; signing: CryptoKeyPair; recipient: CryptoKeyPair; label: string; keyId: string; publicKey: string; recipientId: string; recipientPublic: string; }
interface Credentials { accountId: string; accessToken: string; accessTokenExpiresAt: string; }
interface AccessResult { state: string; credentials?: Credentials; }
export interface WebState { account?: string; state: string; approval?: string; label?: string; keyId?: string; message?: string; }
let client: MatrixClient | undefined, identity = "", generation=0, keys: LocalKeys | undefined, session: Credentials | undefined;
let state: WebState = {state:"Увійдіть в Element"};
const listeners = new Set<()=>void>();
export const webState = (): WebState => state;
export const subscribeWeb = (fn:()=>void): (()=>void) => {listeners.add(fn);return ()=>{listeners.delete(fn);};};
function publish(next: Partial<WebState>): void { state={...state,...next};listeners.forEach(fn=>fn()); }
export function setWebClient(next?: MatrixClient | null): void {
 const id=next?.getUserId(), token=next?.getAccessToken();const tag=id&&token?id+"\n"+token:"";
 client=next??undefined;if(tag===identity)return;identity=tag;generation++;keys=undefined;session=undefined;
 state={account:id??undefined,state:id?"Перевіряємо пристрій":"Увійдіть в Element"};listeners.forEach(fn=>fn());
 window.dispatchEvent(new Event("aegis-close-preview"));if(id&&token)void refreshWeb().catch(()=>publish({state:"Сервер недоступний"}));
}
function db(): Promise<IDBDatabase> {return new Promise((resolve,reject)=>{const r=indexedDB.open("aegis-web-keys-v1",1);r.onupgradeneeded=()=>{r.result.createObjectStore("keys",{keyPath:"account"});r.result.createObjectStore("pins");};r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(new Error("Сховище ключів недоступне"));});}
async function readKeys(account: string): Promise<LocalKeys | undefined> {const d=await db();try{return await new Promise((resolve,reject)=>{const r=d.transaction("keys").objectStore("keys").get(account);r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});}finally{d.close();}}
async function addKeys(value: LocalKeys): Promise<void> {const d=await db();try{await new Promise<void>((resolve,reject)=>{const t=d.transaction("keys","readwrite");t.objectStore("keys").add(value);t.oncomplete=()=>resolve();t.onabort=()=>reject(new Error("Ключ уже створено в іншій вкладці. Оновіть статус."));});}finally{d.close();}}
export async function pinRecipient(account: string, id: string): Promise<void> {const d=await db();try{await new Promise<void>((resolve,reject)=>{const t=d.transaction("pins","readwrite"),s=t.objectStore("pins"),r=s.get(account);r.onsuccess=()=>{if(r.result&&r.result!==id){t.abort();return;}s.put(id,account);};t.oncomplete=()=>resolve();t.onabort=()=>reject(new Error("Ключ одержувача змінився. Надсилання зупинено."));});}finally{d.close();}}
export async function webRequest<T>(path: string, body?: object, matrix=false): Promise<T> {
 const current=generation, token=matrix?client?.getAccessToken():session?.accessToken;
 if(!token)throw new Error("Відкрийте Налаштування та підключіть Aegis.");
 const operationId=(body as {operationId?:string}|undefined)?.operationId;
 const r=await fetch("/aegis-api"+path,{method:body?"POST":"GET",credentials:"omit",cache:"no-store",redirect:"error",headers:{Authorization:"Bearer "+token,...(body?{"Content-Type":"application/json"}:{}),...(operationId?{"Idempotency-Key":operationId}:{})},body:body?JSON.stringify(body):undefined});
 const text=await r.text();if(text.length>65536)throw new Error("Некоректна відповідь Aegis");
 if(current!==generation)throw new Error("Обліковий запис змінився");
 const value=text?JSON.parse(text):{};
 if(!r.ok||value.status==="failed"){if(r.status===401&&!matrix){session=undefined;publish({state:"Потрібне повторне підключення"});}throw new Error(value.error?.code==="enrollment_denied"?"Акаунт уже має інший ключ документів. Використайте початковий пристрій; автоматична заміна заборонена.":"Aegis відхилив операцію: "+(value.error?.code??r.status));}
 return (path.startsWith("/kms/")?value.data:value) as T;
}
export async function refreshWeb(): Promise<void> {const current=generation,account=client?.getUserId();if(!account)return;const stored=await readKeys(account);if(current!==generation)return;keys=stored;
 if(!keys){publish({state:"Ключ цього браузера ще не створено"});return;}
 const result=await webRequest<{state:string}>("/v1/device-access/status",{keyId:keys.keyId},true);if(current!==generation)return;
 if(result.state!=="Approved"||(session&&Date.parse(session.accessTokenExpiresAt)<=Date.now()))session=undefined;
 publish({keyId:keys.keyId,label:keys.label,approval:result.state,state:result.state==="Approved"?(session?"У мережі Aegis":"Схвалено · підключіться"):result.state==="Pending"?"Очікуємо схвалення адміністратора":result.state==="Rejected"?"Запит відхилено":result.state==="Revoked"?"Доступ відкликано":"Ключ створено · надішліть запит"});
}
function credentialJson(c: PublicKeyCredential): object {
 const response=c.response;const common={id:c.id,rawId:url64(new Uint8Array(c.rawId)),type:c.type,extensions:c.getClientExtensionResults()};
 if(response instanceof AuthenticatorAttestationResponse)return {...common,response:{attestationObject:url64(new Uint8Array(response.attestationObject)),clientDataJSON:url64(new Uint8Array(response.clientDataJSON)),transports:response.getTransports?.()??[]}};
 const a=response as AuthenticatorAssertionResponse;return {...common,response:{authenticatorData:url64(new Uint8Array(a.authenticatorData)),clientDataJSON:url64(new Uint8Array(a.clientDataJSON)),signature:url64(new Uint8Array(a.signature)),userHandle:a.userHandle?url64(new Uint8Array(a.userHandle)):null}};
}
async function prove(purpose: "register"|"signin"): Promise<void> {
 const current=generation,account=client?.getUserId(),local=keys;if(!account||!local)throw new Error("Спочатку створіть ключ");
 const options=await webRequest<{challenge:{challengeId:string;payload:string;accountId:string;keyId:string;expiresAt:string};mode:string;publicKey:Record<string,unknown>}>("/v1/web-access/options",{publicKey:local.publicKey,hostname:local.label,purpose},true);
 const c=options.challenge,payload=un64(c.payload),expected="Aegis.DeviceAccess.v1\n"+purpose+"\n"+c.challengeId+"\n"+account+"\n"+local.keyId+"\n"+local.label+"\n";
 if(c.accountId!==account||c.keyId!==local.keyId||!new TextDecoder().decode(payload).startsWith(expected)||Date.parse(c.expiresAt)<=Date.now())throw new Error("Некоректний запит підтвердження");
 const p=options.publicKey as Record<string,any>; // Fido JSON becomes strongly typed after binary fields are decoded.
 p.challenge=bytes(un64(p.challenge));
 const actual=new Uint8Array(p.challenge as ArrayBuffer), bound=await hash(payload);
 if(actual.length!==bound.length||actual.some((x,i)=>x!==bound[i]))throw new Error("Запит не прив’язаний до ключа");
 for(const field of ["allowCredentials","excludeCredentials"])if(p[field])p[field]=p[field].map((d: {id:string})=>({...d,id:bytes(un64(d.id))}));
 let credential: Credential | null;
 if(options.mode==="create"){p.user={...p.user,id:bytes(un64(p.user.id))};credential=await navigator.credentials.create({publicKey:p as PublicKeyCredentialCreationOptions});}
 else if(options.mode==="get")credential=await navigator.credentials.get({publicKey:p as PublicKeyCredentialRequestOptions});
 else throw new Error("Невідоме підтвердження");
 if(!(credential instanceof PublicKeyCredential)||current!==generation)throw new Error("Підтвердження скасовано");
 const signature=await crypto.subtle.sign("RSASSA-PKCS1-v1_5",local.signing.privateKey,bytes(payload));
 const result=await webRequest<AccessResult>("/v1/web-access/complete",{challengeId:c.challengeId,signature:b64(new Uint8Array(signature)),credential:credentialJson(credential)},true);
 if(current!==generation)throw new Error("Обліковий запис змінився");
 if(result.credentials&&result.credentials.accountId===account){session=result.credentials;try{await webRequest("/kms/v1/recipients/enroll",{keyId:local.recipientId,algorithm:"RSA-OAEP-256-RECIPIENT",publicKey:local.recipientPublic,operationId:crypto.randomUUID()});}catch(e){session=undefined;throw e;}}
 else if(result.state!=="Pending"&&result.state!=="Approved")throw new Error("Доступ Aegis: "+result.state);
 await refreshWeb();
}
export async function createWebKeys(label: string): Promise<void> {
 if(!window.isSecureContext||!window.PublicKeyCredential)throw new Error("Потрібен браузер із Passkey у захищеному контексті");
 const account=client?.getUserId(),current=generation;if(!account)throw new Error("Увійдіть в Element");
 keys=await readKeys(account);
 if(!keys){
 if(!label.trim()||label.trim().length>64||/[\x00-\x1f]/.test(label))throw new Error("Назва пристрою: 1–64 символи");
 const signing=await crypto.subtle.generateKey({name:"RSASSA-PKCS1-v1_5",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},false,["sign","verify"]);
 const recipient=await crypto.subtle.generateKey({name:"RSA-OAEP",modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},false,["encrypt","decrypt"]);
 const spki=new Uint8Array(await crypto.subtle.exportKey("spki",signing.publicKey)),rspki=new Uint8Array(await crypto.subtle.exportKey("spki",recipient.publicKey));
 if(current!==generation)throw new Error("Обліковий запис змінився");
 keys={account,signing,recipient,label:label.trim(),keyId:Array.from(await hash(spki),b=>b.toString(16).padStart(2,"0")).join("").toUpperCase(),publicKey:b64(spki),recipientId:url64(await hash(rspki)),recipientPublic:b64(rspki)};await addKeys(keys);
 }
 await prove("register");
}
export async function connectWeb(): Promise<void> {await refreshWeb();await prove("signin");}
export async function authorizeWebAction(): Promise<void> { await refreshWeb(); if(session && Date.parse(session.accessTokenExpiresAt)>Date.now()+30000)await prove("register");else await prove("signin"); }
export function disconnectWeb(): void {generation++;session=undefined;publish({state:"Сеанс Aegis завершено"});window.dispatchEvent(new Event("aegis-close-preview"));}
export function localRecipient(): {key:CryptoKey;id:string} {if(!keys||!session)throw new Error("Aegis не підключено");return {key:keys.recipient.privateKey,id:keys.recipientId};}
export function webGeneration(): number {return generation;}
