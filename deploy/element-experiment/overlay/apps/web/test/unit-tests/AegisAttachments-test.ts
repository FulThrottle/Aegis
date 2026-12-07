import { personalPeer, personalRoomViewState, prepareAegis, startAegisIdentitySync } from "../../src/AegisAttachments";
import type { Room, MatrixClient } from "matrix-js-sdk/src/matrix";
function room(overrides = {}): Room {
    return { isSpaceRoom: () => false, getMyMembership: () => "join", getJoinedMemberCount: () => 2,
        getInvitedMemberCount: () => 0, getJoinRule: () => "invite", getMembers: () => [{}, {}],
        getJoinedMembers: () => [{ userId: "@sender:local" }, { userId: "@recipient:local" }], ...overrides } as unknown as Room;
}
describe("Aegis personal-chat policy", () => {
    it("resolves the sole recipient", () => expect(personalPeer(room(), "@sender:local")).toBe("@recipient:local"));
    it.each([
        { getJoinedMemberCount: () => 3 }, { getInvitedMemberCount: () => 1 },
        { getJoinRule: () => "public" }, { getMembers: () => [{}, {}, {}] },
        { isSpaceRoom: () => true }, { getMyMembership: () => "invite" },
    ])("blocks unsafe rooms", overrides => expect(personalPeer(room(overrides), "@sender:local")).toBeUndefined());
    it("does not send a file to the native endpoint for a group", async () => {
        const fetchMock = jest.fn(); global.fetch = fetchMock;
        const client = { getUserId: () => "@sender:local", getRoom: () => room({ getJoinedMemberCount: () => 3 }),
            getCrypto: () => ({ isEncryptionEnabledInRoom: async () => true }) } as unknown as MatrixClient;
        await expect(prepareAegis(new File(["secret"], "a.txt"), "room", client, { protected: true, ttlMinutes: 15, oneOpen: true })).rejects.toThrow();
        expect(fetchMock).not.toHaveBeenCalled();
    });
});

it("keeps Element no-referrer globally but sends an explicit same-origin Aegis request", async () => {
    const descriptor = Object.getOwnPropertyDescriptor(crypto, "randomUUID");
    Object.defineProperty(crypto, "randomUUID", { configurable: true, value: () => "00000000-0000-4000-8000-000000000001" });
    const fetchMock = jest.fn().mockRejectedValue(new Error("synthetic network failure"));
    const priorFetch = global.fetch; global.fetch = fetchMock;
    const client = { getUserId: () => "@sender:local", getRoom: () => room(),
        getCrypto: () => ({ isEncryptionEnabledInRoom: async () => true }) } as unknown as MatrixClient;
    try {
        await expect(prepareAegis(new File(["sample"], "a.txt"), "room", client,
            { protected: true, ttlMinutes: 15, oneOpen: true })).rejects.toThrow("synthetic network failure");
        expect(fetchMock).toHaveBeenCalledTimes(1);
        expect(fetchMock).toHaveBeenCalledWith("/_aegis/v1/document", expect.objectContaining({ referrerPolicy: "same-origin", redirect: "error", credentials: "omit" }));
    } finally {
        global.fetch = priorFetch;
        if (descriptor) Object.defineProperty(crypto, "randomUUID", descriptor);
        else Reflect.deleteProperty(crypto, "randomUUID");
    }
});

describe("Aegis identity sync", () => {
    afterEach(() => jest.useRealTimers());
    it("sends changed identity and logout only to the same-origin native route, then stops", async () => {
        jest.useFakeTimers();
        const priorFetch = global.fetch;
        const fetchMock = jest.fn().mockResolvedValue({ ok: true }); global.fetch = fetchMock;
        let client: MatrixClient | undefined = { getUserId: () => "@test:local", getAccessToken: () => "synthetic-token" } as unknown as MatrixClient;
        const stop = startAegisIdentitySync(() => client);
        try {
            await Promise.resolve();
            expect(fetchMock).toHaveBeenCalledWith("/_aegis/v1/identity", expect.objectContaining({
                method: "POST", referrerPolicy: "same-origin", credentials: "omit", redirect: "error", cache: "no-store",
                body: JSON.stringify({ accountId: "@test:local", accessToken: "synthetic-token" }),
            }));
            await jest.advanceTimersByTimeAsync(5000); expect(fetchMock).toHaveBeenCalledTimes(1);
            client = undefined;
            await jest.advanceTimersByTimeAsync(5000);
            expect(fetchMock).toHaveBeenLastCalledWith("/_aegis/v1/identity", expect.objectContaining({ body: '{"accountId":null,"accessToken":null}' }));
            stop(); await jest.advanceTimersByTimeAsync(10000); expect(fetchMock).toHaveBeenCalledTimes(2);
        } finally { stop(); global.fetch = priorFetch; }
    });
    it("retries after native host denies a hidden-tab request", async () => {
        jest.useFakeTimers(); const priorFetch = global.fetch;
        const fetchMock = jest.fn().mockResolvedValueOnce({ ok: false }).mockResolvedValue({ ok: true }); global.fetch = fetchMock;
        const stop = startAegisIdentitySync(() => undefined);
        try { await jest.advanceTimersByTimeAsync(5000); expect(fetchMock).toHaveBeenCalledTimes(2); }
        finally { stop(); global.fetch = priorFetch; }
    });
});

describe("Aegis room invitation presentation", () => {
    it("lets invited recipients reach Element accept/decline despite incomplete room state", () => {
        const invited = room({ getMyMembership: () => "invite", getJoinRule: () => undefined, getMembers: () => [] });
        expect(personalRoomViewState(invited, "@recipient:local")).toBe("invitation");
        expect(personalPeer(invited, "@recipient:local")).toBeUndefined();
    });
    it("keeps the sender waiting and cannot send before acceptance", async () => {
        const pending = room({ getJoinedMemberCount: () => 1, getInvitedMemberCount: () => 1,
            getJoinedMembers: () => [{ userId: "@sender:local" }] });
        expect(personalRoomViewState(pending, "@sender:local")).toBe("waiting");
        expect(personalPeer(pending, "@sender:local")).toBeUndefined();
        const previous = global.fetch; const fetchMock = jest.fn(); global.fetch = fetchMock;
        try {
            const client = { getUserId: () => "@sender:local", getRoom: () => pending, getCrypto: () => ({ isEncryptionEnabledInRoom: async () => true }) } as unknown as MatrixClient;
            await expect(prepareAegis(new File(["sample"], "a.txt"), "room", client,
                { protected: true, ttlMinutes: 15, oneOpen: true })).rejects.toThrow();
            expect(fetchMock).not.toHaveBeenCalled();
        } finally { global.fetch = previous; }
    });
    it("becomes ready after the recipient joins", () => expect(personalRoomViewState(room(), "@sender:local")).toBe("ready"));
    it.each([{ getJoinedMemberCount: () => 3 }, { getJoinRule: () => "public" },
        { isSpaceRoom: () => true }, { getMyMembership: () => "leave" }])("still blocks unsafe rooms", overrides => {
        expect(personalRoomViewState(room(overrides), "@sender:local")).toBe("blocked");
    });
});