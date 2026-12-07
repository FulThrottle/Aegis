namespace Aegis.Domain.Cryptography;

public readonly record struct EncryptedPayloadVersion
{
    public EncryptedPayloadVersion(int value)
    {
        if (value < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(value), value, "Encrypted payload version must be at least 1.");
        }

        Value = value;
    }

    public int Value { get; }

    public static EncryptedPayloadVersion Current { get; } = new(1);

    public override string ToString() => Value.ToString();
}
