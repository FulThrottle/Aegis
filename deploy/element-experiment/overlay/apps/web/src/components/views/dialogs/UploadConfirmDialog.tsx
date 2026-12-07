import { isAegisWeb } from "../../../AegisWebAccess";
/*
Copyright 2024 New Vector Ltd.
Copyright 2019-2021 The Matrix.org Foundation C.I.C.
Copyright 2019 Michael Telatynski <7t3chguy@gmail.com>

SPDX-License-Identifier: AGPL-3.0-only OR GPL-3.0-only OR LicenseRef-Element-Commercial
Please see LICENSE files in the repository root for full details.
*/

import { type AegisPolicy, supportsAegis } from "../../../AegisAttachments";
import React, { type JSX } from "react";
import { FilesIcon } from "@vector-im/compound-design-tokens/assets/web/icons";

import { _t } from "../../../languageHandler";
import BaseDialog from "./BaseDialog";
import DialogButtons from "../elements/DialogButtons";
import { fileSize } from "../../../utils/FileUtils";

interface IProps {
    file: File;
    currentIndex: number;
    totalFiles: number;
    aegisRecipient?: string;
    onFinished: (uploadConfirmed: boolean, uploadAll?: boolean, aegisPolicy?: AegisPolicy) => void;
}

interface IState {
    objectUrl?: string;
    protected: boolean;
    ttlMinutes: number;
    oneOpen: boolean;
}

export default class UploadConfirmDialog extends React.Component<IProps, IState> {
    public static defaultProps: Partial<IProps> = {
        totalFiles: 1,
        currentIndex: 0,
    };

    public constructor(props: IProps) {
        super(props);

        this.state = { protected: supportsAegis(props.file), ttlMinutes: 15, oneOpen: true };
    }

    public componentDidMount(): void {
        if (this.props.file.type.startsWith("image/") || this.props.file.type.startsWith("video/")) {
            this.setState({
                // We do not filter the mimetype using getBlobSafeMimeType here as if the user is uploading the file
                // themselves they should be trusting it enough to open/load it, and it will be rendered into a hidden
                // canvas for thumbnail generation anyway
                objectUrl: URL.createObjectURL(this.props.file),
            });
        }
    }

    public componentWillUnmount(): void {
        if (this.state.objectUrl) URL.revokeObjectURL(this.state.objectUrl);
    }

    private onCancelClick = (): void => {
        this.props.onFinished(false);
    };

    private onUploadClick = (): void => {
        this.props.onFinished(true, false, { protected: this.state.protected, ttlMinutes: this.state.ttlMinutes, oneOpen: this.state.oneOpen });
    };

    private onUploadAllClick = (): void => {
        this.props.onFinished(true, true);
    };

    public render(): React.ReactNode {
        let title: string;
        if (this.props.totalFiles > 1 && this.props.currentIndex !== undefined) {
            title = _t("upload_file|title_progress", {
                current: this.props.currentIndex + 1,
                total: this.props.totalFiles,
            });
        } else {
            title = _t("upload_file|title");
        }

        const fileId = `mx-uploadconfirmdialog-${this.props.file.name}`;
        const mimeType = this.props.file.type;

        let preview: JSX.Element | undefined;
        let placeholder: JSX.Element | undefined;
        if (mimeType.startsWith("image/")) {
            preview = (
                <img
                    className="mx_UploadConfirmDialog_imagePreview"
                    src={this.state.objectUrl}
                    aria-labelledby={fileId}
                />
            );
        } else if (mimeType.startsWith("video/")) {
            preview = (
                <video
                    className="mx_UploadConfirmDialog_imagePreview"
                    src={this.state.objectUrl}
                    playsInline
                    controls={false}
                />
            );
        } else {
            placeholder = <FilesIcon className="mx_UploadConfirmDialog_fileIcon" height="18px" width="18px" />;
        }

        let uploadAllButton: JSX.Element | undefined;
        if (!supportsAegis(this.props.file) && this.props.currentIndex + 1 < this.props.totalFiles) {
            uploadAllButton = <button onClick={this.onUploadAllClick}>{_t("upload_file|upload_all_button")}</button>;
        }

        return (
            <BaseDialog
                className="mx_UploadConfirmDialog"
                fixedWidth={false}
                onFinished={this.onCancelClick}
                title={title}
                contentId="mx_Dialog_content"
            >
                <div id="mx_Dialog_content">
                    <div className="mx_UploadConfirmDialog_previewOuter">
                        <div className="mx_UploadConfirmDialog_previewInner">
                            {preview && <div>{preview}</div>}
                            <div id={fileId}>
                                {placeholder}
                                {this.props.file.name} ({fileSize(this.props.file.size)})
                            </div>
                        </div>
                    </div>
                    {supportsAegis(this.props.file) && <fieldset style={{ padding: 16, marginTop: 16 }}>
                        <legend>Захист Aegis</legend>
                        <p>Одержувач: <strong>{this.props.aegisRecipient ?? "Особистий чат не підтверджено"}</strong></p>
                        <label><input type="checkbox" checked={this.state.protected}
                            onChange={e => this.setState({ protected: e.target.checked })} /> Захищене надсилання</label>
                        {this.state.protected && <>
                            <p><label>Доступний протягом (хв): <input aria-label="Строк доступу в хвилинах" type="number" min="1" max="1440"
                                value={this.state.ttlMinutes} onChange={e => this.setState({ ttlMinutes: Number(e.target.value) })} /></label></p>
                            <p><label><input type="checkbox" checked={this.state.oneOpen}
                                onChange={e => this.setState({ oneOpen: e.target.checked })} /> Одна дозволена видача ключа</label></p>
                            <p>{isAegisWeb() ? "Системне підтвердження Passkey захистить надсилання." : "Windows Hello підтвердить надсилання."} Строк і відкликання обмежують майбутню видачу ключа.</p>
                        </>}
                    </fieldset>}
                </div>

                <DialogButtons
                    primaryButton={this.state.protected ? "Надіслати захищений документ" : _t("action|upload")}
                    primaryDisabled={this.state.protected && (!this.props.aegisRecipient || !Number.isInteger(this.state.ttlMinutes) || this.state.ttlMinutes < 1 || this.state.ttlMinutes > 1440)}
                    hasCancel={false}
                    onPrimaryButtonClick={this.onUploadClick}
                    focus={true}
                >
                    {uploadAllButton}
                </DialogButtons>
            </BaseDialog>
        );
    }
}
