namespace Aegis.Domain.Documents;

public enum DocumentLifecycleState
{
    Imported = 0,
    Prepared = 1,
    Encrypted = 2,
    DecryptedForViewing = 3,
    Viewed = 4,
    Expired = 5,
    Cleared = 6,
    Failed = 7
}
