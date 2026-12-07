namespace Aegis.Domain.Cryptography;

public readonly record struct KeyScope
{
    public KeyScope(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Key scope cannot be empty.", nameof(value));
        }

        Value = value;
    }

    public string Value { get; }

    public static KeyScope LocalUser { get; } = new("local-user");

    public override string ToString() => Value;
}
