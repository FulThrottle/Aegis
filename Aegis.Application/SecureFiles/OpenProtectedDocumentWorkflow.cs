using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Application.SecureFiles;

public sealed class OpenProtectedDocumentWorkflow : IOpenProtectedDocumentWorkflow
{
    private readonly ISecurePackageV3Codec _packageCodec;
    private readonly IProtectedActionGate _protectedActionGate;
    private readonly IKmsPolicyClient _kmsPolicyClient;
    private readonly ISecurePackageOpener _packageOpener;

    public OpenProtectedDocumentWorkflow(
        ISecurePackageV3Codec packageCodec,
        IProtectedActionGate protectedActionGate,
        IKmsPolicyClient kmsPolicyClient,
        ISecurePackageOpener packageOpener)
    {
        _packageCodec = packageCodec;
        _protectedActionGate = protectedActionGate;
        _kmsPolicyClient = kmsPolicyClient;
        _packageOpener = packageOpener;
    }

    public async Task<OpenProtectedDocumentResult> OpenAsync(
        OpenProtectedDocumentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var validation = await _packageCodec.ValidateStructureAsync(request.Package, cancellationToken);
        if (!validation.Succeeded || validation.Descriptor is null)
        {
            return OpenProtectedDocumentResult.Failure(MapValidationStatus(validation.Status), validation.FailureReason);
        }

        var gate = await _protectedActionGate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Authenticate before requesting protected document access."),
            cancellationToken);
        if (!gate.Succeeded)
        {
            return OpenProtectedDocumentResult.Failure(
                OpenProtectedDocumentStatus.AuthenticationDenied,
                gate.FailureReason);
        }

        var descriptor = validation.Descriptor;
        var release = await _kmsPolicyClient.AuthorizeOpenAsync(
            new AuthorizeOpenRequest(
                descriptor.DocumentId,
                descriptor.GrantReference,
                descriptor.PolicyDigest,
                descriptor.RegistrationContextDigest,
                request.OperationId,
                descriptor.PackageDigest),
            cancellationToken);
        if (!release.Succeeded || release.ReleaseMaterial is null)
        {
            return OpenProtectedDocumentResult.Failure(MapKmsStatus(release.Status), release.FailureReason);
        }

        using var releaseMaterial = release.ReleaseMaterial;
        var opened = await _packageOpener.OpenAsync(request.Package, releaseMaterial, cancellationToken);
        return opened.Succeeded && opened.PreviewSession is not null
            ? OpenProtectedDocumentResult.Success(opened.PreviewSession)
            : OpenProtectedDocumentResult.Failure(OpenProtectedDocumentStatus.InvalidPayload, opened.FailureReason);
    }

    private static OpenProtectedDocumentStatus MapValidationStatus(SecurePackageValidationStatus status) => status switch
    {
        SecurePackageValidationStatus.UnsupportedVersion => OpenProtectedDocumentStatus.UnsupportedPackage,
        SecurePackageValidationStatus.TooLarge => OpenProtectedDocumentStatus.PackageTooLarge,
        SecurePackageValidationStatus.InternalError => OpenProtectedDocumentStatus.InternalError,
        _ => OpenProtectedDocumentStatus.InvalidPackage
    };

    private static OpenProtectedDocumentStatus MapKmsStatus(KmsAccessStatus status) => status switch
    {
        KmsAccessStatus.NotYetAvailable => OpenProtectedDocumentStatus.NotYetAvailable,
        KmsAccessStatus.AlreadyRedeemed => OpenProtectedDocumentStatus.AlreadyRedeemed,
        KmsAccessStatus.Expired => OpenProtectedDocumentStatus.Expired,
        KmsAccessStatus.Revoked => OpenProtectedDocumentStatus.Revoked,
        KmsAccessStatus.DeviceReplacedOrRevoked => OpenProtectedDocumentStatus.DeviceNotAuthorized,
        KmsAccessStatus.RetrySameOperation => OpenProtectedDocumentStatus.RetrySameOperation,
        KmsAccessStatus.TemporarilyUnavailable => OpenProtectedDocumentStatus.TemporarilyUnavailable,
        KmsAccessStatus.PermanentReleaseFailure => OpenProtectedDocumentStatus.InternalError,
        _ => OpenProtectedDocumentStatus.AccessDenied
    };
}
