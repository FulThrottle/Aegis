namespace Aegis.Domain.Cryptography;

public enum KeyLifecycleState
{
    Created = 0,
    Loaded = 1,
    Active = 2,
    Rotated = 3,
    Revoked = 4,
    Expired = 5,
    Destroyed = 6
}
