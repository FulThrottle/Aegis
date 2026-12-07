using System.Buffers.Binary;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Security.Cryptography;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class SecurePackageV3Codec : ISecurePackageV3Codec
{
    public const int FixedPrefixLength = 32;
    public const int MaximumHeaderLength = 16 * 1024;
    public const int MaximumCiphertextLength = 32 * 1024 * 1024 - FixedPrefixLength - MaximumHeaderLength - 12 - 16;
    public const int NonceLength = 12;
    public const int TagLength = 16;
    public const ushort FormatVersion = 3;
    public const ushort Flags = 0;
    public const int MaximumPackageLength = FixedPrefixLength + MaximumHeaderLength + NonceLength + MaximumCiphertextLength + TagLength;

    private const string ContentEncryption = "AES-256-GCM";
    private const int PayloadSchema = 1;
    private static readonly byte[] Magic = "AEGISV3\0"u8.ToArray();
    private static readonly byte[] AadDomainSeparator = "AEGIS-PACKAGE-V3\0"u8.ToArray();
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly string[] RequiredPropertyNames =
    [
        "formatVersion",
        "documentId",
        "grantReference",
        "contentEncryption",
        "payloadSchema",
        "policyDigest",
        "registrationContextDigest",
        "plaintextLength",
        "createdAt"
    ];

    public ProtectedPackage Write(SecurePackageV3WriteRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateWriteRequest(request);

        var ciphertext = request.Ciphertext;
        var context = CreateEncryptionContext(request.Header, ciphertext.Length);
        return Write(context, request.Nonce, ciphertext, request.Tag);
    }

    public SecurePackageV3EncryptionContext CreateEncryptionContext(
        SecurePackageV3Header header,
        int ciphertextLength)
    {
        ArgumentNullException.ThrowIfNull(header);
        if (ciphertextLength is < 1 or > MaximumCiphertextLength)
        {
            throw new ArgumentOutOfRangeException(nameof(ciphertextLength));
        }

        var headerBytes = WriteHeader(header);
        if (headerBytes.Length is < 1 or > MaximumHeaderLength)
        {
            throw new ArgumentOutOfRangeException(nameof(header), "Encoded header is outside the v3 limit.");
        }

        var prefix = CreateFixedPrefix(headerBytes.Length, ciphertextLength);
        return new SecurePackageV3EncryptionContext(
            header,
            ciphertextLength,
            prefix,
            headerBytes,
            CreateAad(prefix, headerBytes));
    }

    public ProtectedPackage Write(
        SecurePackageV3EncryptionContext context,
        byte[] nonce,
        byte[] ciphertext,
        byte[] tag)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(tag);
        if (nonce.Length != NonceLength || tag.Length != TagLength || ciphertext.Length != context.CiphertextLength)
        {
            throw new ArgumentException("Frame parts do not match the v3 encryption context.");
        }

        var headerBytes = context.HeaderBytes;
        var prefix = context.FixedPrefix;
        var packageBytes = GC.AllocateUninitializedArray<byte>(
            FixedPrefixLength + headerBytes.Length + nonce.Length + ciphertext.Length + tag.Length);
        var offset = 0;
        prefix.CopyTo(packageBytes, offset);
        offset += prefix.Length;
        headerBytes.CopyTo(packageBytes, offset);
        offset += headerBytes.Length;
        nonce.CopyTo(packageBytes, offset);
        offset += nonce.Length;
        ciphertext.CopyTo(packageBytes, offset);
        offset += ciphertext.Length;
        tag.CopyTo(packageBytes, offset);

        return new ProtectedPackage(packageBytes);
    }

    public SecurePackageV3ReadResult Read(ProtectedPackage package, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(package);
        cancellationToken.ThrowIfCancellationRequested();
        if (package.Length == 0)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.EmptyPackage);
        }

        if (package.Length > MaximumPackageLength)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.PackageTooLarge);
        }

        var bytes = package.Content;

        if (bytes.Length < FixedPrefixLength)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.InvalidLength);
        }

        var prefix = bytes.AsSpan(0, FixedPrefixLength);
        if (!prefix[..Magic.Length].SequenceEqual(Magic))
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.InvalidMagic);
        }

        if (BinaryPrimitives.ReadUInt16BigEndian(prefix.Slice(8, 2)) != FormatVersion)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.UnsupportedVersion);
        }

        if (BinaryPrimitives.ReadUInt16BigEndian(prefix.Slice(10, 2)) != Flags)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.UnsupportedFlags);
        }

        var headerLength = BinaryPrimitives.ReadUInt32BigEndian(prefix.Slice(12, 4));
        var ciphertextLength = BinaryPrimitives.ReadUInt64BigEndian(prefix.Slice(16, 8));
        if (headerLength is < 1 or > MaximumHeaderLength || ciphertextLength is < 1 or > MaximumCiphertextLength)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.InvalidLength);
        }

        if (prefix[24] != NonceLength)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.InvalidNonceLength);
        }

        if (prefix[25] != TagLength)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.InvalidTagLength);
        }

        if (!prefix.Slice(26, 6).SequenceEqual(stackalloc byte[6]))
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.NonZeroReserved);
        }

        ulong expectedLength;
        try
        {
            expectedLength = checked((ulong)FixedPrefixLength + headerLength + NonceLength + ciphertextLength + TagLength);
        }
        catch (OverflowException)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.InvalidLength);
        }

        if (expectedLength != (ulong)bytes.Length)
        {
            return SecurePackageV3ReadResult.Failure(SecurePackageV3ReadStatus.TrailingOrTruncatedData);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var headerOffset = FixedPrefixLength;
        var nonceOffset = checked(headerOffset + (int)headerLength);
        var ciphertextOffset = nonceOffset + NonceLength;
        var tagOffset = checked(ciphertextOffset + (int)ciphertextLength);
        var headerBytes = bytes.AsSpan(headerOffset, (int)headerLength).ToArray();
        var headerResult = ReadHeader(headerBytes);
        if (!headerResult.Succeeded || headerResult.Header is null)
        {
            return SecurePackageV3ReadResult.Failure(headerResult.Status, headerResult.FailureReason);
        }

        var fixedPrefix = prefix.ToArray();
        var aad = CreateAad(fixedPrefix, headerBytes);
        return SecurePackageV3ReadResult.Success(
            headerResult.Header,
            fixedPrefix,
            headerBytes,
            bytes.AsSpan(nonceOffset, NonceLength).ToArray(),
            bytes.AsSpan(ciphertextOffset, (int)ciphertextLength).ToArray(),
            bytes.AsSpan(tagOffset, TagLength).ToArray(),
            aad);
    }

    public Task<SecurePackageValidationResult> ValidateStructureAsync(
        ProtectedPackage package,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var result = Read(package, cancellationToken);
            if (result.Succeeded && result.Header is not null)
            {
                var header = result.Header;
                return Task.FromResult(SecurePackageValidationResult.Valid(
                    new SecurePackageDescriptor(
                        header.DocumentId,
                        header.GrantReference,
                        header.PolicyDigest,
                        header.RegistrationContextDigest,
                        ToBase64Url(SHA256.HashData(package.Content)))));
            }

            return Task.FromResult(SecurePackageValidationResult.Failure(MapValidationStatus(result.Status), result.FailureReason));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return Task.FromResult(SecurePackageValidationResult.Failure(
                SecurePackageValidationStatus.InternalError,
                "The protected package could not be validated."));
        }
    }

    public static byte[] CreateAad(byte[] fixedPrefix, byte[] exactHeaderBytes)
    {
        ArgumentNullException.ThrowIfNull(fixedPrefix);
        ArgumentNullException.ThrowIfNull(exactHeaderBytes);
        if (fixedPrefix.Length != FixedPrefixLength)
        {
            throw new ArgumentException("The v3 fixed prefix must contain exactly 32 bytes.", nameof(fixedPrefix));
        }

        var aad = GC.AllocateUninitializedArray<byte>(AadDomainSeparator.Length + fixedPrefix.Length + exactHeaderBytes.Length);
        AadDomainSeparator.CopyTo(aad, 0);
        fixedPrefix.CopyTo(aad, AadDomainSeparator.Length);
        exactHeaderBytes.CopyTo(aad, AadDomainSeparator.Length + fixedPrefix.Length);
        return aad;
    }

    private static byte[] CreateFixedPrefix(int headerLength, int ciphertextLength)
    {
        var prefix = new byte[FixedPrefixLength];
        Magic.CopyTo(prefix, 0);
        BinaryPrimitives.WriteUInt16BigEndian(prefix.AsSpan(8, 2), FormatVersion);
        BinaryPrimitives.WriteUInt16BigEndian(prefix.AsSpan(10, 2), Flags);
        BinaryPrimitives.WriteUInt32BigEndian(prefix.AsSpan(12, 4), checked((uint)headerLength));
        BinaryPrimitives.WriteUInt64BigEndian(prefix.AsSpan(16, 8), checked((ulong)ciphertextLength));
        prefix[24] = NonceLength;
        prefix[25] = TagLength;
        return prefix;
    }

    private static byte[] WriteHeader(SecurePackageV3Header header)
    {
        ValidateOpaqueHeaderValue(header.DocumentId.Value, "documentId");
        ValidateOpaqueHeaderValue(header.GrantReference.Value, "grantReference");
        ValidateDigest(header.PolicyDigest.Value, "policyDigest");
        ValidateDigest(header.RegistrationContextDigest.Value, "registrationContextDigest");
        if (header.PlaintextLength is < 1 or > MaximumCiphertextLength)
        {
            throw new ArgumentOutOfRangeException(nameof(header), "Plaintext length is outside the v3 limit.");
        }

        if (header.CreatedAt.Offset != TimeSpan.Zero)
        {
            throw new ArgumentException("createdAt must use UTC.", nameof(header));
        }

        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions
        {
            Indented = false,
            Encoder = JavaScriptEncoder.Default,
            SkipValidation = false
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("formatVersion", FormatVersion);
            writer.WriteString("documentId", header.DocumentId.Value);
            writer.WriteString("grantReference", header.GrantReference.Value);
            writer.WriteString("contentEncryption", ContentEncryption);
            writer.WriteNumber("payloadSchema", PayloadSchema);
            writer.WriteString("policyDigest", header.PolicyDigest.Value);
            writer.WriteString("registrationContextDigest", header.RegistrationContextDigest.Value);
            writer.WriteNumber("plaintextLength", header.PlaintextLength);
            writer.WriteString("createdAt", FormatCreatedAt(header.CreatedAt));
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private static HeaderReadResult ReadHeader(byte[] headerBytes)
    {
        if (headerBytes.Length >= 3 && headerBytes.AsSpan(0, 3).SequenceEqual(new byte[] { 0xEF, 0xBB, 0xBF }))
        {
            return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidUtf8Header, "UTF-8 BOM is forbidden.");
        }

        try
        {
            _ = StrictUtf8.GetString(headerBytes);
        }
        catch (DecoderFallbackException)
        {
            return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidUtf8Header);
        }

        try
        {
            var reader = new Utf8JsonReader(headerBytes, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4
            });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            int? formatVersion = null;
            string? documentId = null;
            string? grantReference = null;
            string? contentEncryption = null;
            int? payloadSchema = null;
            string? policyDigest = null;
            string? registrationContextDigest = null;
            long? plaintextLength = null;
            string? createdAt = null;

            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
                }

                var propertyName = reader.GetString()!;
                if (!RequiredPropertyNames.Contains(propertyName, StringComparer.Ordinal) || !seen.Add(propertyName))
                {
                    return HeaderReadResult.Failure(SecurePackageV3ReadStatus.DuplicateOrUnknownHeaderField);
                }

                if (!reader.Read())
                {
                    return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
                }

                switch (propertyName)
                {
                    case "formatVersion" when reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out var version):
                        formatVersion = version;
                        break;
                    case "documentId" when reader.TokenType == JsonTokenType.String:
                        documentId = reader.GetString();
                        break;
                    case "grantReference" when reader.TokenType == JsonTokenType.String:
                        grantReference = reader.GetString();
                        break;
                    case "contentEncryption" when reader.TokenType == JsonTokenType.String:
                        contentEncryption = reader.GetString();
                        break;
                    case "payloadSchema" when reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out var schema):
                        payloadSchema = schema;
                        break;
                    case "policyDigest" when reader.TokenType == JsonTokenType.String:
                        policyDigest = reader.GetString();
                        break;
                    case "registrationContextDigest" when reader.TokenType == JsonTokenType.String:
                        registrationContextDigest = reader.GetString();
                        break;
                    case "plaintextLength" when reader.TokenType == JsonTokenType.Number && reader.TryGetInt64(out var length):
                        plaintextLength = length;
                        break;
                    case "createdAt" when reader.TokenType == JsonTokenType.String:
                        createdAt = reader.GetString();
                        break;
                    default:
                        return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject || reader.Read() || seen.Count != RequiredPropertyNames.Length)
            {
                return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
            }

            if (formatVersion != FormatVersion)
            {
                return HeaderReadResult.Failure(SecurePackageV3ReadStatus.UnsupportedVersion);
            }

            if (!string.Equals(contentEncryption, ContentEncryption, StringComparison.Ordinal))
            {
                return HeaderReadResult.Failure(SecurePackageV3ReadStatus.UnsupportedAlgorithm);
            }

            if (payloadSchema != PayloadSchema)
            {
                return HeaderReadResult.Failure(SecurePackageV3ReadStatus.UnsupportedPayloadSchema);
            }

            ValidateOpaqueHeaderValue(documentId, "documentId");
            ValidateOpaqueHeaderValue(grantReference, "grantReference");
            ValidateDigest(policyDigest, "policyDigest");
            ValidateDigest(registrationContextDigest, "registrationContextDigest");
            if (plaintextLength is null
                || plaintextLength.Value < 1
                || plaintextLength.Value > MaximumCiphertextLength
                || !TryParseCreatedAt(createdAt, out var parsedCreatedAt))
            {
                return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
            }

            return HeaderReadResult.Success(new SecurePackageV3Header(
                new DocumentId(documentId!),
                new GrantReference(grantReference!),
                new PolicyDigest(policyDigest!),
                new RegistrationContextDigest(registrationContextDigest!),
                plaintextLength.Value,
                parsedCreatedAt));
        }
        catch (JsonException)
        {
            return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
        }
        catch (ArgumentException)
        {
            return HeaderReadResult.Failure(SecurePackageV3ReadStatus.InvalidHeaderSchema);
        }
    }

    private static void ValidateWriteRequest(SecurePackageV3WriteRequest request)
    {
        if (request.Nonce.Length != NonceLength)
        {
            throw new ArgumentException("AES-GCM nonce must contain exactly 12 bytes.", nameof(request));
        }

        if (request.Tag.Length != TagLength)
        {
            throw new ArgumentException("AES-GCM tag must contain exactly 16 bytes.", nameof(request));
        }

        if (request.Ciphertext.Length is < 1 or > MaximumCiphertextLength)
        {
            throw new ArgumentOutOfRangeException(nameof(request), "Ciphertext length is outside the v3 limit.");
        }
    }

    private static void ValidateOpaqueHeaderValue(string? value, string field)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128 || value.Any(character => character > 0x7F || char.IsControl(character)))
        {
            throw new ArgumentException($"{field} must be 1..128 visible ASCII characters.", field);
        }
    }

    private static void ValidateDigest(string? value, string field)
    {
        if (value is null || value.Length != 43 || value.Any(character =>
                !(character is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')))
        {
            throw new ArgumentException($"{field} must be a canonical base64url SHA-256 digest.", field);
        }

        var padded = value.Replace('-', '+').Replace('_', '/') + "=";
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(padded);
        }
        catch (FormatException exception)
        {
            throw new ArgumentException($"{field} must be a canonical base64url SHA-256 digest.", field, exception);
        }

        if (decoded.Length != 32 || !string.Equals(ToBase64Url(decoded), value, StringComparison.Ordinal))
        {
            throw new ArgumentException($"{field} must be a canonical base64url SHA-256 digest.", field);
        }
    }

    private static string ToBase64Url(byte[] value) =>
        Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string FormatCreatedAt(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture);

    private static bool TryParseCreatedAt(string? value, out DateTimeOffset result)
    {
        if (value is not null && DateTimeOffset.TryParseExact(
                value,
                "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                out result))
        {
            return string.Equals(FormatCreatedAt(result), value, StringComparison.Ordinal);
        }

        result = default;
        return false;
    }

    private static SecurePackageValidationStatus MapValidationStatus(SecurePackageV3ReadStatus status) => status switch
    {
        SecurePackageV3ReadStatus.UnsupportedVersion => SecurePackageValidationStatus.UnsupportedVersion,
        SecurePackageV3ReadStatus.PackageTooLarge => SecurePackageValidationStatus.TooLarge,
        SecurePackageV3ReadStatus.InternalError => SecurePackageValidationStatus.InternalError,
        _ => SecurePackageValidationStatus.Invalid
    };

    private sealed record HeaderReadResult(
        bool Succeeded,
        SecurePackageV3ReadStatus Status,
        SecurePackageV3Header? Header = null,
        string? FailureReason = null)
    {
        public static HeaderReadResult Success(SecurePackageV3Header header) =>
            new(true, SecurePackageV3ReadStatus.Succeeded, header);
        public static HeaderReadResult Failure(SecurePackageV3ReadStatus status, string? reason = null) =>
            new(false, status, null, reason);
    }
}
