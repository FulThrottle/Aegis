using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Infrastructure.Messaging;
using Aegis.Infrastructure.Messaging.Matrix;
using Aegis.Infrastructure.Messaging.WebView2;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.Messaging;

[TestClass]
public sealed class ProtectedAttachmentExchangeStoreTests
{
    private const string Digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    [TestMethod]
    public async Task InternalAegisDownload_IsReservedValidatedAndKeptAsCiphertext()
    {
        await using var context = Context.Create();
        var reservation = await context.Store.ReserveInboundAsync(context.InternalUri, "message.aegis");
        Assert.IsTrue(reservation.Succeeded);
        var package = CreatePackage();
        await File.WriteAllBytesAsync(reservation.Reservation!.DestinationPath, package.Content);

        var completed = await context.Store.CompleteInboundAsync(reservation.Reservation.ReservationId);

        Assert.IsTrue(completed.Succeeded);
        Assert.IsTrue(File.Exists(completed.Download!.CachedPath));
        CollectionAssert.AreEqual(package.Content, await File.ReadAllBytesAsync(completed.Download.CachedPath));
        var latest = await context.Store.GetLatestInboundAsync();
        Assert.IsNotNull(latest);
        Assert.AreEqual(completed.Download.CachedPath, latest.CachedPath);
    }

    [TestMethod]
    public async Task LatestInbound_WhenCacheIsEmpty_ReturnsNull()
    {
        await using var context = Context.Create();
        Assert.IsNull(await context.Store.GetLatestInboundAsync());
    }

    [TestMethod]
    public async Task ExternalOrNonAegisDownload_IsRejectedBeforePathReservation()
    {
        await using var context = Context.Create();
        Assert.IsFalse((await context.Store.ReserveInboundAsync(new Uri("https://example.com/file.aegis"), "file.aegis")).Succeeded);
        Assert.IsFalse((await context.Store.ReserveInboundAsync(context.InternalUri, "document.txt")).Succeeded);
        Assert.IsFalse(Directory.Exists(context.Root));
    }

    [TestMethod]
    public async Task InvalidOrInterruptedDownload_IsDeleted()
    {
        await using var context = Context.Create();
        var invalid = (await context.Store.ReserveInboundAsync(context.InternalUri, "invalid.aegis")).Reservation!;
        await File.WriteAllBytesAsync(invalid.DestinationPath, [1, 2, 3]);
        Assert.IsFalse((await context.Store.CompleteInboundAsync(invalid.ReservationId)).Succeeded);
        Assert.IsFalse(File.Exists(invalid.DestinationPath));

        var interrupted = (await context.Store.ReserveInboundAsync(context.InternalUri, "interrupted.aegis")).Reservation!;
        await File.WriteAllBytesAsync(interrupted.DestinationPath, [1, 2, 3]);
        await context.Store.AbandonInboundAsync(interrupted.ReservationId);
        Assert.IsFalse(File.Exists(interrupted.DestinationPath));
    }

    [TestMethod]
    public async Task OutboundHandoff_StagesOnlyValidV3AndRequiresExplicitDeliveryConfirmation()
    {
        await using var context = Context.Create();
        var result = await context.Store.SendAsync(CreatePackage());

        Assert.IsTrue(result.Succeeded);
        Assert.IsTrue(result.RequiresUserDeliveryConfirmation);
        Assert.IsNotNull(result.DeliveryReceiptReference);
        Assert.HasCount(1, Directory.GetFiles(Path.Combine(context.Root, "Outbound"), "*.aegis"));
        Assert.IsFalse((await context.Store.SendAsync(new ProtectedPackage([1, 2, 3]))).Succeeded);
        await context.Store.ClearAsync();
        Assert.HasCount(0, Directory.GetFiles(context.Root, "*", SearchOption.AllDirectories));
    }

    private static ProtectedPackage CreatePackage()
    {
        var codec = new SecurePackageV3Codec();
        return codec.Write(new SecurePackageV3WriteRequest(new SecurePackageV3Header(
            new DocumentId("document-1"), new GrantReference("grant-1"), new PolicyDigest(Digest),
            new RegistrationContextDigest(Digest), 4, new DateTimeOffset(2026, 7, 19, 0, 0, 0, TimeSpan.Zero)),
            new byte[12], [1, 2, 3, 4], new byte[16]));
    }

    private sealed class Context : IAsyncDisposable
    {
        private Context(string root, ProtectedAttachmentExchangeStore store, Uri internalUri)
        { Root = root; Store = store; InternalUri = internalUri; }
        public string Root { get; }
        public ProtectedAttachmentExchangeStore Store { get; }
        public Uri InternalUri { get; }
        public static Context Create()
        {
            var root = Path.Combine(Path.GetTempPath(), "AegisExchangeTests", Guid.NewGuid().ToString("N"));
            var configuration = StaticMessengerConfigurationProvider.CreateDevelopmentDefaults();
            return new(root, new ProtectedAttachmentExchangeStore(root,
                new DefaultExternalLinkPolicy(configuration), new SecurePackageV3Codec()), configuration.ElementWebUrl.Value);
        }
        public ValueTask DisposeAsync() { if (Directory.Exists(Root)) Directory.Delete(Root, true); return ValueTask.CompletedTask; }
    }
}
