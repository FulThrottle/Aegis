/*
Copyright 2025 Element Creations Ltd.

SPDX-License-Identifier: AGPL-3.0-only OR GPL-3.0-only OR LicenseRef-Element-Commercial
Please see LICENSE files in the repository root for full details.
*/

import React from "react";
import { render } from "jest-matrix-react";
import { fireEvent } from "@testing-library/react";
import { secureRandomString } from "matrix-js-sdk/src/randomstring";

import UploadConfirmDialog from "../../../../../src/components/views/dialogs/UploadConfirmDialog.tsx";

describe("<UploadConfirmDialog />", () => {
    it("should display image preview", () => {
        const url = "blob:null/1234-5678-9101-1121";
        jest.spyOn(URL, "createObjectURL").mockReturnValue(url);

        const file = new File([secureRandomString(1024 * 124)], "image.png", { type: "image/png" });
        const { asFragment, getByRole } = render(
            <UploadConfirmDialog file={file} currentIndex={0} totalFiles={1} onFinished={jest.fn()} />,
        );

        expect(getByRole("img")).toHaveAttribute("src", url);
        expect(asFragment()).toMatchSnapshot();
    });
});

describe("Aegis upload settings", () => {
    const file = new File(["sample"], "document.txt", { type: "text/plain" });
    it("sends selected policy with the original confirmation", () => {
        const onFinished = jest.fn();
        const view = render(<UploadConfirmDialog file={file} currentIndex={0} totalFiles={1} aegisRecipient="@recipient:local" onFinished={onFinished} />);
        fireEvent.change(view.getByLabelText("Строк доступу в хвилинах"), { target: { value: "30" } });
        fireEvent.click(view.getByRole("button", { name: "Надіслати захищений документ" }));
        expect(onFinished).toHaveBeenCalledWith(true, false, { protected: true, ttlMinutes: 30, oneOpen: true });
    });
    it("blocks protected send without a recipient or with invalid duration", () => {
        const view = render(<UploadConfirmDialog file={file} currentIndex={0} totalFiles={1} onFinished={jest.fn()} />);
        expect(view.getByRole("button", { name: "Надіслати захищений документ" })).toBeDisabled();
        view.rerender(<UploadConfirmDialog file={file} currentIndex={0} totalFiles={1} aegisRecipient="@recipient:local" onFinished={jest.fn()} />);
        fireEvent.change(view.getByLabelText("Строк доступу в хвилинах"), { target: { value: "0" } });
        expect(view.getByRole("button", { name: "Надіслати захищений документ" })).toBeDisabled();
    });
    it("requires an explicit choice for ordinary upload", () => {
        const onFinished = jest.fn();
        const view = render(<UploadConfirmDialog file={file} currentIndex={0} totalFiles={1} aegisRecipient="@recipient:local" onFinished={onFinished} />);
        fireEvent.click(view.getByLabelText("Захищене надсилання"));
        fireEvent.click(view.getByRole("button", { name: "Upload" }));
        expect(onFinished).toHaveBeenCalledWith(true, false, { protected: false, ttlMinutes: 15, oneOpen: true });
    });
});
