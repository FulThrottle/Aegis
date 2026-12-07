using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Documents;

public sealed record PrepareDocumentResult(
    PrepareDocumentStatus Status,
    SecureDocumentDescriptor? Descriptor = null,
    EncryptedDocumentPayload? EncryptedPayload = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == PrepareDocumentStatus.Succeeded;

    public static PrepareDocumentResult Success(
        SecureDocumentDescriptor descriptor,
        EncryptedDocumentPayload encryptedPayload) =>
        new(PrepareDocumentStatus.Succeeded, descriptor, encryptedPayload);

    public static PrepareDocumentResult SourceNotFound(string? failureReason = null) =>
        new(PrepareDocumentStatus.SourceNotFound, FailureReason: failureReason);

    public static PrepareDocumentResult UnsupportedFormat(string? failureReason = null) =>
        new(PrepareDocumentStatus.UnsupportedFormat, FailureReason: failureReason);

    public static PrepareDocumentResult InvalidPayload(string? failureReason = null) =>
        new(PrepareDocumentStatus.InvalidPayload, FailureReason: failureReason);

    public static PrepareDocumentResult InternalError(string? failureReason = null) =>
        new(PrepareDocumentStatus.InternalError, FailureReason: failureReason);

    public static PrepareDocumentResult NotImplemented(string? failureReason = null) =>
        new(PrepareDocumentStatus.NotImplemented, FailureReason: failureReason);
}
