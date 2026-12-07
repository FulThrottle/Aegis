using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class SecurePackageV3CodecTests
{
    private const string ZeroDigest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string OneDigest = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    private const string ExpectedHeader = "{\"formatVersion\":3,\"documentId\":\"document-1\",\"grantReference\":\"grant-1\",\"contentEncryption\":\"AES-256-GCM\",\"payloadSchema\":1,\"policyDigest\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"registrationContextDigest\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\",\"plaintextLength\":42,\"createdAt\":\"2026-07-12T12:34:56.000Z\"}";
    private const string ExpectedPrefixHex = "4145474953563300000300000000013F00000000000000040C10000000000000";
    private const string ExpectedAadDigestHex = "31905C63CE81F5703992AED8661360B7AC52AFD22C7C622023E185DA6FE118E0";

    [TestMethod]
    public void Write_GoldenVector_ProducesExactHeaderPrefixAndAadDigest()
    {
        var codec = new SecurePackageV3Codec();

        var result = codec.Read(codec.Write(CreateWriteRequest()));

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(ExpectedHeader, Encoding.UTF8.GetString(result.HeaderBytes!));
        Assert.AreEqual(ExpectedPrefixHex, Convert.ToHexString(result.FixedPrefix!));
        Assert.AreEqual(ExpectedAadDigestHex, Convert.ToHexString(SHA256.HashData(result.Aad!)));
        Assert.AreEqual(32 + 319 + 12 + 4 + 16, codec.Write(CreateWriteRequest()).Length);
    }

    [TestMethod]
    public void Read_Roundtrip_PreservesAllFramePartsAndHeaderValues()
    {
        var codec = new SecurePackageV3Codec();
        var request = CreateWriteRequest();

        var result = codec.Read(codec.Write(request));

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(request.Header, result.Header);
        CollectionAssert.AreEqual(request.Nonce, result.Nonce);
        CollectionAssert.AreEqual(request.Ciphertext, result.Ciphertext);
        CollectionAssert.AreEqual(request.Tag, result.Tag);
    }

    [TestMethod]
    public async Task ValidateStructureAsync_ReturnsApplicationDescriptorWithoutExposingFrameBytes()
    {
        ISecurePackageV3Codec codec = new SecurePackageV3Codec();

        var result = await codec.ValidateStructureAsync(new SecurePackageV3Codec().Write(CreateWriteRequest()));

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(new DocumentId("document-1"), result.Descriptor!.DocumentId);
        Assert.AreEqual(new GrantReference("grant-1"), result.Descriptor.GrantReference);
        Assert.AreEqual(43, result.Descriptor.PackageDigest!.Length);
    }

    [TestMethod]
    [DataRow(9, 0x04, SecurePackageV3ReadStatus.UnsupportedVersion)]
    [DataRow(10, 0x01, SecurePackageV3ReadStatus.UnsupportedFlags)]
    [DataRow(24, 0x0B, SecurePackageV3ReadStatus.InvalidNonceLength)]
    [DataRow(25, 0x0F, SecurePackageV3ReadStatus.InvalidTagLength)]
    [DataRow(26, 0x01, SecurePackageV3ReadStatus.NonZeroReserved)]
    public void Read_TamperedPrefix_IsRejected(int offset, int value, SecurePackageV3ReadStatus expectedStatus)
    {
        var codec = new SecurePackageV3Codec();
        var bytes = codec.Write(CreateWriteRequest()).Content;
        bytes[offset] = checked((byte)value);

        var result = codec.Read(new ProtectedPackage(bytes));

        Assert.AreEqual(expectedStatus, result.Status);
    }

    [TestMethod]
    public void Read_TruncatedAndTrailingFrames_AreRejected()
    {
        var codec = new SecurePackageV3Codec();
        var bytes = codec.Write(CreateWriteRequest()).Content;

        var truncated = codec.Read(new ProtectedPackage(bytes[..^1]));
        var trailing = codec.Read(new ProtectedPackage([.. bytes, 0x00]));

        Assert.AreEqual(SecurePackageV3ReadStatus.TrailingOrTruncatedData, truncated.Status);
        Assert.AreEqual(SecurePackageV3ReadStatus.TrailingOrTruncatedData, trailing.Status);
    }

    [TestMethod]
    public void Read_InvalidMagic_IsRejected()
    {
        var codec = new SecurePackageV3Codec();
        var bytes = codec.Write(CreateWriteRequest()).Content;
        bytes[0] ^= 0x01;

        Assert.AreEqual(
            SecurePackageV3ReadStatus.InvalidMagic,
            codec.Read(new ProtectedPackage(bytes)).Status);
    }

    [TestMethod]
    public void Read_PackageAboveMaximum_IsRejectedBeforeFrameParsing()
    {
        var codec = new SecurePackageV3Codec();
        var oversized = new ProtectedPackage(new byte[SecurePackageV3Codec.MaximumPackageLength + 1]);

        Assert.AreEqual(SecurePackageV3ReadStatus.PackageTooLarge, codec.Read(oversized).Status);
    }

    [TestMethod]
    public void Read_HugeDeclaredCiphertext_IsRejectedBeforeAllocation()
    {
        var codec = new SecurePackageV3Codec();
        var bytes = codec.Write(CreateWriteRequest()).Content;
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(16, 8), (ulong)SecurePackageV3Codec.MaximumCiphertextLength + 1);

        var result = codec.Read(new ProtectedPackage(bytes));

        Assert.AreEqual(SecurePackageV3ReadStatus.InvalidLength, result.Status);
    }

    [TestMethod]
    public void Read_InvalidUtf8AndBomHeaders_AreRejected()
    {
        var codec = new SecurePackageV3Codec();
        var package = codec.Write(CreateWriteRequest());
        var invalidUtf8 = package.Content;
        invalidUtf8[32] = 0xFF;
        var bomHeader = Encoding.UTF8.GetBytes("\uFEFF" + ExpectedHeader);

        var invalidUtf8Result = codec.Read(new ProtectedPackage(invalidUtf8));
        var bomResult = codec.Read(ReplaceHeader(package, bomHeader));

        Assert.AreEqual(SecurePackageV3ReadStatus.InvalidUtf8Header, invalidUtf8Result.Status);
        Assert.AreEqual(SecurePackageV3ReadStatus.InvalidUtf8Header, bomResult.Status);
    }

    [TestMethod]
    [DataRow("{\"formatVersion\":3,\"formatVersion\":3,\"documentId\":\"document-1\",\"grantReference\":\"grant-1\",\"contentEncryption\":\"AES-256-GCM\",\"payloadSchema\":1,\"policyDigest\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"registrationContextDigest\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\",\"plaintextLength\":42,\"createdAt\":\"2026-07-12T12:34:56.000Z\"}", SecurePackageV3ReadStatus.DuplicateOrUnknownHeaderField)]
    [DataRow("{\"formatVersion\":3,\"documentId\":\"document-1\",\"grantReference\":\"grant-1\",\"contentEncryption\":\"AES-256-GCM\",\"payloadSchema\":1,\"policyDigest\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"registrationContextDigest\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\",\"plaintextLength\":42,\"createdAt\":\"2026-07-12T12:34:56.000Z\",\"unknown\":1}", SecurePackageV3ReadStatus.DuplicateOrUnknownHeaderField)]
    [DataRow("{\"formatVersion\":3,\"documentId\":\"document-1\"}", SecurePackageV3ReadStatus.InvalidHeaderSchema)]
    public void Read_DuplicateUnknownOrMissingHeaderFields_AreRejected(string header, SecurePackageV3ReadStatus expectedStatus)
    {
        var codec = new SecurePackageV3Codec();
        var result = codec.Read(ReplaceHeader(codec.Write(CreateWriteRequest()), Encoding.UTF8.GetBytes(header)));
        Assert.AreEqual(expectedStatus, result.Status);
    }

    [TestMethod]
    public void Read_UnsupportedAlgorithmAndSchema_AreDistinctFailures()
    {
        var codec = new SecurePackageV3Codec();
        var package = codec.Write(CreateWriteRequest());

        var algorithm = codec.Read(ReplaceHeader(
            package,
            Encoding.UTF8.GetBytes(ExpectedHeader.Replace("AES-256-GCM", "AES-128-GCM", StringComparison.Ordinal))));
        var schema = codec.Read(ReplaceHeader(
            package,
            Encoding.UTF8.GetBytes(ExpectedHeader.Replace("\"payloadSchema\":1", "\"payloadSchema\":2", StringComparison.Ordinal))));

        Assert.AreEqual(SecurePackageV3ReadStatus.UnsupportedAlgorithm, algorithm.Status);
        Assert.AreEqual(SecurePackageV3ReadStatus.UnsupportedPayloadSchema, schema.Status);
    }

    [TestMethod]
    public void Read_FloatingPointLengthAndNonCanonicalTimestamp_AreRejected()
    {
        var codec = new SecurePackageV3Codec();
        var package = codec.Write(CreateWriteRequest());
        var floatingLength = ExpectedHeader.Replace("\"plaintextLength\":42", "\"plaintextLength\":4.2", StringComparison.Ordinal);
        var nonCanonicalTime = ExpectedHeader.Replace("2026-07-12T12:34:56.000Z", "2026-07-12T12:34:56+00:00", StringComparison.Ordinal);

        Assert.AreEqual(
            SecurePackageV3ReadStatus.InvalidHeaderSchema,
            codec.Read(ReplaceHeader(package, Encoding.UTF8.GetBytes(floatingLength))).Status);
        Assert.AreEqual(
            SecurePackageV3ReadStatus.InvalidHeaderSchema,
            codec.Read(ReplaceHeader(package, Encoding.UTF8.GetBytes(nonCanonicalTime))).Status);
    }

    [TestMethod]
    public void Read_ValidHeaderChange_ChangesAadDigest()
    {
        var codec = new SecurePackageV3Codec();
        var original = codec.Read(codec.Write(CreateWriteRequest()));
        var modifiedHeader = Encoding.UTF8.GetBytes(ExpectedHeader.Replace("grant-1", "grant-2", StringComparison.Ordinal));
        var modified = codec.Read(ReplaceHeader(codec.Write(CreateWriteRequest()), modifiedHeader));

        Assert.IsTrue(modified.Succeeded);
        CollectionAssert.AreNotEqual(SHA256.HashData(original.Aad!), SHA256.HashData(modified.Aad!));
    }

    [TestMethod]
    public void Read_WhenCancelled_StopsBeforeParsing()
    {
        var codec = new SecurePackageV3Codec();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Assert.ThrowsExactly<OperationCanceledException>(() =>
            codec.Read(codec.Write(CreateWriteRequest()), cancellation.Token));
    }

    private static SecurePackageV3WriteRequest CreateWriteRequest() =>
        new(
            new SecurePackageV3Header(
                new DocumentId("document-1"),
                new GrantReference("grant-1"),
                new PolicyDigest(ZeroDigest),
                new RegistrationContextDigest(OneDigest),
                42,
                new DateTimeOffset(2026, 7, 12, 12, 34, 56, TimeSpan.Zero)),
            Enumerable.Range(0, 12).Select(value => (byte)value).ToArray(),
            [0x10, 0x20, 0x30, 0x40],
            Enumerable.Range(0xA0, 16).Select(value => (byte)value).ToArray());

    private static ProtectedPackage ReplaceHeader(ProtectedPackage package, byte[] replacementHeader)
    {
        var original = package.Content;
        var originalHeaderLength = checked((int)BinaryPrimitives.ReadUInt32BigEndian(original.AsSpan(12, 4)));
        var tailOffset = SecurePackageV3Codec.FixedPrefixLength + originalHeaderLength;
        var result = new byte[SecurePackageV3Codec.FixedPrefixLength + replacementHeader.Length + original.Length - tailOffset];
        original.AsSpan(0, SecurePackageV3Codec.FixedPrefixLength).CopyTo(result);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(12, 4), checked((uint)replacementHeader.Length));
        replacementHeader.CopyTo(result, SecurePackageV3Codec.FixedPrefixLength);
        original.AsSpan(tailOffset).CopyTo(result.AsSpan(SecurePackageV3Codec.FixedPrefixLength + replacementHeader.Length));
        return new ProtectedPackage(result);
    }
}
