import * as AegisAttachments from "../../src/AegisAttachments";
import { RoomUploadViewModel } from "../../src/viewmodels/room/RoomUploadViewModel";
import { TimelineRenderingType } from "../../src/contexts/RoomContext";
import { MatrixDispatcher } from "../../src/dispatcher/dispatcher";
import { ComposerApi } from "../../src/modules/ComposerApi";
import ContentMessages from "../../src/ContentMessages";
import Modal from "../../src/Modal";
import UploadConfirmDialog from "../../src/components/views/dialogs/UploadConfirmDialog";
import { mkStubRoom, stubClient } from "../test-utils";
import type { Room, MatrixClient } from "matrix-js-sdk/src/matrix";

it("paperclip and drag/drop reach the identical Aegis dialog with the same recipient", async () => {
    const client = stubClient();
    const room = mkStubRoom("!personal:local", undefined, undefined);
    Object.assign(room, { isSpaceRoom: () => false, getMyMembership: () => "join", getJoinedMemberCount: () => 2,
        getInvitedMemberCount: () => 0, getJoinRule: () => "invite", getMembers: () => [{}, {}],
        getJoinedMembers: () => [{ userId: "@sender:local" }, { userId: "@recipient:local" }], maySendMessage: () => true });
    Object.assign(client, { getRoom: () => room, getUserId: () => "@sender:local", isGuest: () => false });
    const dispatcher = new MatrixDispatcher();
    const vm = new RoomUploadViewModel(room as Room, client as MatrixClient, TimelineRenderingType.Room,
        dispatcher, undefined, undefined, () => {}, new ComposerApi(dispatcher));
    const content = ContentMessages.sharedInstance();
    const media = Object.getOwnPropertyDescriptor(content, "mediaConfig");
    Object.defineProperty(content, "mediaConfig", { configurable: true, writable: true, value: {} });
    const dialog = jest.spyOn(Modal, "createDialog").mockImplementation(() => ({ finished: Promise.resolve([false]), close: () => {} }) as never);
    const file = new File(["sample"], "same-file.txt", { type: "text/plain" });
    try {
        await vm.initiateViaInputFiles([file]);
        await vm.initiateViaDataTransfer({ files: [file] } as unknown as DataTransfer);
        expect(dialog).toHaveBeenCalledTimes(2);
        for (const call of dialog.mock.calls) {
            expect(call[0]).toBe(UploadConfirmDialog);
            expect(call[1]).toEqual(expect.objectContaining({ file, aegisRecipient: "@recipient:local" }));
        }
    } finally {
        dialog.mockRestore(); vm.dispose();
        if (media) Object.defineProperty(content, "mediaConfig", media);
    }
});


it.each([false, true])("disconnected Aegis: protected=%s sends only the explicitly chosen mode", async (protectedSend) => {
    const client = stubClient();
    const room = mkStubRoom("!personal:local", undefined, undefined);
    Object.assign(room, { isSpaceRoom: () => false, getMyMembership: () => "join", getJoinedMemberCount: () => 2,
        getInvitedMemberCount: () => 0, getJoinRule: () => "invite", getMembers: () => [{}, {}],
        getJoinedMembers: () => [{ userId: "@sender:local" }, { userId: "@recipient:local" }], maySendMessage: () => true });
    Object.assign(client, { getRoom: () => room, getUserId: () => "@sender:local", isGuest: () => false });
    const content = new ContentMessages();
    Object.defineProperty(content, "mediaConfig", { configurable: true, value: {} });
    const file = new File(["sample"], "ordinary.txt", { type: "text/plain" });
    const prepare = jest.spyOn(AegisAttachments, "prepareAegis").mockRejectedValue(new Error("Aegis disconnected"));
    const send = jest.spyOn(content, "sendContentToRoom").mockResolvedValue();
    const dialog = jest.spyOn(Modal, "createDialog").mockImplementation(() => ({ finished: Promise.resolve([true, false,
        { protected: protectedSend, ttlMinutes: 15, oneOpen: false }]), close: () => {} }) as never);
    try {
        await content.sendContentListToRoom([file], room.roomId, undefined, undefined, client);
        if (protectedSend) {
            expect(prepare).toHaveBeenCalledTimes(1);
            expect(send).not.toHaveBeenCalled();
        } else {
            expect(prepare).not.toHaveBeenCalled();
            expect(send).toHaveBeenCalledTimes(1);
            expect(send.mock.calls[0][0]).toBe(file);
            expect(send.mock.calls[0][6]).toBeUndefined();
        }
    } finally { prepare.mockRestore(); send.mockRestore(); dialog.mockRestore(); }
});
