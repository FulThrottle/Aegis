namespace Aegis.Domain.Cryptography;

public readonly record struct AlgorithmName
{
    public AlgorithmName(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Algorithm name cannot be empty.", nameof(value));
        }

        Value = value;
    }

    public string Value { get; }

    public static AlgorithmName Aes256Gcm { get; } = new("AES-256-GCM");

    public override string ToString() => Value;
}
