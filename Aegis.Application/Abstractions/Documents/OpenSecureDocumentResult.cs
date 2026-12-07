namespace Aegis.Application.Abstractions.Documents;

public sealed record OpenSecureDocumentResult(
    OpenSecureDocumentStatus Status,
    DocumentPreviewSession? PreviewSession = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == OpenSecureDocumentStatus.Succeeded;

    public static OpenSecureDocumentResult Success(DocumentPreviewSession previewSession) =>
        new(OpenSecureDocumentStatus.Succeeded, previewSession);

    public static OpenSecureDocumentResult AccessDenied(string? failureReason = null) =>
        new(OpenSecureDocumentStatus.AccessDenied, FailureReason: failureReason);

    public static OpenSecureDocumentResult Expired(string? failureReason = null) =>
        new(OpenSecureDocumentStatus.Expired, FailureReason: failureReason);

    public static OpenSecureDocumentResult OneOpenAlreadyUsed(string? failureReason = null) =>
        new(OpenSecureDocumentStatus.OneOpenAlreadyUsed, FailureReason: failureReason);

    public static OpenSecureDocumentResult InvalidPayload(string? failureReason = null) =>
        new(OpenSecureDocumentStatus.InvalidPayload, FailureReason: failureReason);

    public static OpenSecureDocumentResult UnsupportedFormat(string? failureReason = null) =>
        new(OpenSecureDocumentStatus.UnsupportedFormat, FailureReason: failureReason);

    public static OpenSecureDocumentResult InternalError(string? failureReason = null) =>
        new(OpenSecureDocumentStatus.InternalError, FailureReason: failureReason);

    public static OpenSecureDocumentResult NotImplemented(string? failureReason = null) =>
        new(OpenSecureDocumentStatus.NotImplemented, FailureReason: failureReason);
}
