/*
Copyright 2024 New Vector Ltd.
Copyright 2024 The Matrix.org Foundation C.I.C.

SPDX-License-Identifier: AGPL-3.0-only OR GPL-3.0-only OR LicenseRef-Element-Commercial
Please see LICENSE files in the repository root for full details.
*/

import fetchMock from "@fetch-mock/jest";
import { mocked } from "jest-mock";

import { mediaFromMxc } from "../../../src/customisations/Media";
import { stubClient } from "../../test-utils";

describe("Media", () => {
    it("should not download error if server returns one", async () => {
        const cli = stubClient();
        // eslint-disable-next-line no-restricted-properties
        mocked(cli.mxcUrlToHttp).mockImplementation(
            (mxc) => `https://matrix.org/_matrix/media/r0/download/${mxc.slice(6)}`,
        );

        fetchMock.get("https://matrix.org/_matrix/media/r0/download/matrix.org/1234", {
            status: 404,
            body: { errcode: "M_NOT_FOUND", error: "Not found" },
        });

        const media = mediaFromMxc("mxc://matrix.org/1234");
        await expect(media.downloadSource()).rejects.toThrow("Not found");
    });
});

describe("Aegis authenticated media", () => {
    const savedFetch = global.fetch;
    afterEach(() => { window.aegisWeb = false; global.fetch = savedFetch; });
    it("downloads from the homeserver with authorization, without redirects or URL tokens", async () => {
        window.aegisWeb = true;
        const cli = stubClient();
        cli.getAccessToken = jest.fn().mockReturnValue("synthetic-token");
        cli.getHomeserverUrl = jest.fn().mockReturnValue("https://homeserver.test/");
        const response = { ok: true } as Response;
        global.fetch = jest.fn().mockResolvedValue(response);
        await expect(mediaFromMxc("mxc://remote.test/file-id", cli).downloadSource()).resolves.toBe(response);
        expect((global.fetch as jest.Mock).mock.calls).toEqual([["https://homeserver.test/_matrix/client/v1/media/download/remote.test/file-id", {
            headers: { Authorization: "Bearer synthetic-token" }, credentials: "omit", cache: "no-store", redirect: "error",
        }]]);
    });
    it("does not fall back to an anonymous request when the token is missing", async () => {
        window.aegisWeb = true;
        const cli = stubClient();
        cli.getAccessToken = jest.fn().mockReturnValue(undefined);
        global.fetch = jest.fn();
        await expect(mediaFromMxc("mxc://remote.test/file-id", cli).downloadSource()).rejects.toThrow();
        expect((global.fetch as jest.Mock).mock.calls).toHaveLength(0);
    });
});