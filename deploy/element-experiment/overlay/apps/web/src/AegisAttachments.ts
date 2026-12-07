// Aegis experimental integration. Matrix transport remains inside Element.
import type { MatrixClient, MatrixEvent, Room } from "matrix-js-sdk/src/matrix";

import { isAegisWeb, setWebClient } from "./AegisWebAccess";
import { prepareWeb, webDocumentAction } from "./AegisWebCrypto";

export interface AegisPolicy { protected: boolean; ttlMinutes: number; oneOpen: boolean; }
export interface AegisDescriptor {
    documentId: string; grantReference: string; policyDigest: string;
    registrationContextDigest: string; packageDigest?: string; confirmationOperationId?: string; revokeOperationId?: string;
}
export interface AegisPrepared { file: File; descriptor: AegisDescriptor; senderId: string; recipientId: string; }
export const AEGIS_KEY = "org.aegis.protected.v1";

export function personalPeer(room: Room | null | undefined, sender: string | null | undefined): string | undefined {
    if (!room || !sender || room.isSpaceRoom() || room.getMyMembership() !== "join" ||
        room.getJoinedMemberCount() !== 2 || room.getInvitedMemberCount() !== 0 ||
        room.getJoinRule() !== "invite" || room.getMembers().length !== 2) return;
    const peers = room.getJoinedMembers().filter(member => member.userId !== sender);
    return peers.length === 1 ? peers[0].userId : undefined;
}

// Invitation UI must remain reachable before both members have joined.
// This controls presentation only; every send still requires personalPeer.
export function personalRoomViewState(room: Room, sender: string | null | undefined): "ready" | "invitation" | "waiting" | "blocked" {
    if (!sender || room.isSpaceRoom()) return "blocked";
    if (room.getMyMembership() === "invite") return "invitation";
    if (personalPeer(room, sender)) return "ready";
    if (room.getMyMembership() === "join" && room.getJoinRule() === "invite" &&
        room.getJoinedMemberCount() === 1 && room.getInvitedMemberCount() === 1 &&
        room.getMembers().length === 2 && room.getJoinedMembers().some(member => member.userId === sender)) return "waiting";
    return "blocked";
}
export function supportsAegis(file: File): boolean { return /\.(txt|pdf|docx|xlsx)$/i.test(file.name); }
async function request(metadata: Record<string, unknown>, file?: File): Promise<Response> {
    const response = await fetch("/_aegis/v1/document", {
        method: "POST", credentials: "omit", cache: "no-store", redirect: "error",
        // Element globally suppresses referrers; native Aegis requires a same-origin caller.
        // Override only this private route, never relax the page-wide privacy policy.
        referrerPolicy: "same-origin",
        headers: { "X-Aegis-Metadata": encodeURIComponent(JSON.stringify(metadata)), "Content-Type": "application/octet-stream" },
        body: file ?? new Uint8Array(0),
    });
    if (!response.ok) {
        let reason = "Операція Aegis недоступна. Відкрийте експериментальний месенджер у Aegis.";
        try { reason = (await response.json()).error ?? reason; } catch { /* A standalone browser has no native endpoint. */ }
        throw new Error(reason);
    }
    return response;
}
export async function prepareAegis(file: File, roomId: string, client: MatrixClient, policy: AegisPolicy): Promise<AegisPrepared> {
    const senderId = client.getUserId();
    const room = client.getRoom(roomId);
    const recipientId = personalPeer(room, senderId);
    const encrypted = await client.getCrypto()?.isEncryptionEnabledInRoom(roomId);
    if (!senderId || !room || !recipientId || !encrypted || !supportsAegis(file) ||
        !Number.isInteger(policy.ttlMinutes) || policy.ttlMinutes < 1 || policy.ttlMinutes > 1440 ||
        file.size <= 0 || file.size > 32 * 1024 * 1024 - 32768) throw new Error("Потрібен зашифрований особистий чат, TXT/PDF/Word/Excel і строк 1–1440 хв.");
    if (isAegisWeb()) return prepareWeb(file, senderId, recipientId, policy);
    const response = await request({ action: "prepare", operationId: crypto.randomUUID(), senderId, recipientId,
        fileName: file.name, joinedMembers: room.getJoinedMemberCount(), invitedMembers: room.getInvitedMemberCount(),
        encrypted, ttlMinutes: policy.ttlMinutes, oneOpen: policy.oneOpen }, file);
    const header = response.headers.get("X-Aegis-Document");
    if (!header) throw new Error("Aegis не повернув захищений пакет.");
    const descriptor: AegisDescriptor = { ...JSON.parse(decodeURIComponent(header)), confirmationOperationId: crypto.randomUUID(), revokeOperationId: crypto.randomUUID() };
    const bytes = await response.arrayBuffer();
    if (bytes.byteLength <= 0 || bytes.byteLength > 32 * 1024 * 1024) throw new Error("Некоректний розмір пакета.");
    return { file: new File([bytes], descriptor.documentId + ".aegis", { type: "application/octet-stream" }), descriptor, senderId, recipientId };
}
export async function confirmAegis(prepared: AegisPrepared, eventId: string): Promise<void> {
    if (isAegisWeb()) { await webDocumentAction(prepared.descriptor, "confirm", eventId); return; }
    await request({ action: "confirm", senderId: prepared.senderId, descriptor: prepared.descriptor,
        eventId, operationId: prepared.descriptor.confirmationOperationId ?? crypto.randomUUID() });
}
export async function eventAegisAction(event: MatrixEvent, client: MatrixClient, action: "revoke" | "status" | "confirm"): Promise<string> {
    const descriptor = event.getContent()[AEGIS_KEY] as AegisDescriptor | undefined;
    if (!descriptor) throw new Error("Це не захищений документ Aegis.");
    const response = isAegisWeb() ? undefined : await request({ action, descriptor, senderId: client.getUserId(),
        eventId: event.getId(), operationId: (action === "confirm" ? descriptor.confirmationOperationId : action === "revoke" ? descriptor.revokeOperationId : undefined) ?? crypto.randomUUID() });
    const result = response ? await response.json() : await webDocumentAction(descriptor, action, event.getId());
    return action === "status" ? `Стан: ${result.state}; доставка: ${result.deliveryState}; доступ до: ${new Date(result.expiresAt).toLocaleString()}`
        : action === "confirm" ? "Надсилання підтверджено в Aegis." : "Подальшу видачу ключа заборонено. Уже отриманий вміст не видаляється.";
}

// Authorized identity bootstrap: only the private native route receives the Matrix token.
// Aegis keeps it in memory and verifies it through the fixed local KMS/Synapse.
export function startAegisIdentitySync(getClient: () => MatrixClient | null | undefined): () => void {
    let previous: string | undefined;
    let busy = false;
    let stopped = false;
    const update = async (): Promise<void> => {
        if (busy || stopped) return;
        const client = getClient();
        if (isAegisWeb()) { setWebClient(client); return; }
        const accountId = client?.getUserId() ?? null;
        const accessToken = client?.getAccessToken() ?? null;
        const body = JSON.stringify({ accountId, accessToken });
        if (body === previous) return;
        busy = true;
        try {
            const response = await fetch("/_aegis/v1/identity", {
                method: "POST", credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "same-origin",
                headers: { "Content-Type": "application/json", "X-Aegis-Metadata": encodeURIComponent('{"action":"identity"}') }, body,
            });
            if (response.ok && !stopped) previous = body;
        } catch { /* Hidden/standalone host: retry without logging credential data. */ }
        finally { busy = false; }
    };
    void update();
    const timer = window.setInterval(() => void update(), 5000);
    return () => { stopped = true; window.clearInterval(timer); previous = undefined; if (isAegisWeb()) setWebClient(undefined); };
}
