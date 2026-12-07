using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed record SecurePackageV3Header(
    DocumentId DocumentId,
    GrantReference GrantReference,
    PolicyDigest PolicyDigest,
    RegistrationContextDigest RegistrationContextDigest,
    long PlaintextLength,
    DateTimeOffset CreatedAt);

public enum SecurePackageV3ReadStatus
{
    Succeeded,
    EmptyPackage,
    PackageTooLarge,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedFlags,
    InvalidLength,
    InvalidUtf8Header,
    InvalidHeaderSchema,
    DuplicateOrUnknownHeaderField,
    UnsupportedAlgorithm,
    UnsupportedPayloadSchema,
    InvalidNonceLength,
    InvalidTagLength,
    NonZeroReserved,
    TrailingOrTruncatedData,
    Cancelled,
    InternalError
}

public sealed class SecurePackageV3ReadResult
{
    private readonly byte[]? _fixedPrefix;
    private readonly byte[]? _headerBytes;
    private readonly byte[]? _nonce;
    private readonly byte[]? _ciphertext;
    private readonly byte[]? _tag;
    private readonly byte[]? _aad;

    private SecurePackageV3ReadResult(
        SecurePackageV3ReadStatus status,
        SecurePackageV3Header? header = null,
        byte[]? fixedPrefix = null,
        byte[]? headerBytes = null,
        byte[]? nonce = null,
        byte[]? ciphertext = null,
        byte[]? tag = null,
        byte[]? aad = null,
        string? failureReason = null)
    {
        Status = status;
        Header = header;
        _fixedPrefix = fixedPrefix?.ToArray();
        _headerBytes = headerBytes?.ToArray();
        _nonce = nonce?.ToArray();
        _ciphertext = ciphertext?.ToArray();
        _tag = tag?.ToArray();
        _aad = aad?.ToArray();
        FailureReason = failureReason;
    }

    public SecurePackageV3ReadStatus Status { get; }
    public bool Succeeded => Status == SecurePackageV3ReadStatus.Succeeded && Header is not null;
    public SecurePackageV3Header? Header { get; }
    public byte[]? FixedPrefix => _fixedPrefix?.ToArray();
    public byte[]? HeaderBytes => _headerBytes?.ToArray();
    public byte[]? Nonce => _nonce?.ToArray();
    public byte[]? Ciphertext => _ciphertext?.ToArray();
    public byte[]? Tag => _tag?.ToArray();
    public byte[]? Aad => _aad?.ToArray();
    public string? FailureReason { get; }

    public static SecurePackageV3ReadResult Success(
        SecurePackageV3Header header,
        byte[] fixedPrefix,
        byte[] headerBytes,
        byte[] nonce,
        byte[] ciphertext,
        byte[] tag,
        byte[] aad) =>
        new(SecurePackageV3ReadStatus.Succeeded, header, fixedPrefix, headerBytes, nonce, ciphertext, tag, aad);

    public static SecurePackageV3ReadResult Failure(SecurePackageV3ReadStatus status, string? reason = null) =>
        new(status, failureReason: reason);
}

public sealed class SecurePackageV3WriteRequest
{
    private readonly byte[] _nonce;
    private readonly byte[] _ciphertext;
    private readonly byte[] _tag;

    public SecurePackageV3WriteRequest(
        SecurePackageV3Header header,
        byte[] nonce,
        byte[] ciphertext,
        byte[] tag)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(tag);
        Header = header;
        _nonce = nonce.ToArray();
        _ciphertext = ciphertext.ToArray();
        _tag = tag.ToArray();
    }

    public SecurePackageV3Header Header { get; }
    public byte[] Nonce => _nonce.ToArray();
    public byte[] Ciphertext => _ciphertext.ToArray();
    public byte[] Tag => _tag.ToArray();
}

public sealed class SecurePackageV3EncryptionContext
{
    private readonly byte[] _fixedPrefix;
    private readonly byte[] _headerBytes;
    private readonly byte[] _aad;

    internal SecurePackageV3EncryptionContext(
        SecurePackageV3Header header,
        int ciphertextLength,
        byte[] fixedPrefix,
        byte[] headerBytes,
        byte[] aad)
    {
        Header = header;
        CiphertextLength = ciphertextLength;
        _fixedPrefix = fixedPrefix;
        _headerBytes = headerBytes;
        _aad = aad;
    }

    public SecurePackageV3Header Header { get; }
    public int CiphertextLength { get; }
    public byte[] FixedPrefix => _fixedPrefix.ToArray();
    public byte[] HeaderBytes => _headerBytes.ToArray();
    public byte[] Aad => _aad.ToArray();
}
