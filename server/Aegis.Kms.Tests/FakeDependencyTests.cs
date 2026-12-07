using Aegis.Kms.Infrastructure.Fakes;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class FakeDependencyTests
{
    [TestMethod]
    public async Task In_memory_store_is_ready_but_key_provider_fails_closed()
    {
        var store = new InMemoryKmsStateStore();
        var provider = new UnavailableKeyReleaseProvider();

        Assert.IsTrue(await store.IsReadyAsync());
        Assert.IsFalse(await provider.IsReadyAsync());
    }
}
