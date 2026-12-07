namespace Aegis.Domain.SecureFiles;

public readonly record struct GrantReference
{
    public GrantReference(string value) => Value = Validate(value, "Grant reference");
    public string Value { get; }
    public override string ToString() => Value;

    private static string Validate(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 255)
        {
            throw new ArgumentException($"{name} must contain between 1 and 255 characters.", nameof(value));
        }

        return value;
    }
}

public readonly record struct OperationId
{
    public OperationId(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128)
        {
            throw new ArgumentException("Operation ID must contain between 1 and 128 characters.", nameof(value));
        }

        Value = value;
    }

    public string Value { get; }
    public override string ToString() => Value;
}

public readonly record struct PolicyDigest
{
    public PolicyDigest(string value) => Value = ValidateDigest(value, nameof(value));
    public string Value { get; }
    public override string ToString() => Value;

    private static string ValidateDigest(string value, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128)
        {
            throw new ArgumentException("Policy digest must contain between 1 and 128 characters.", parameterName);
        }

        return value;
    }
}

public readonly record struct RegistrationContextDigest
{
    public RegistrationContextDigest(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128)
        {
            throw new ArgumentException("Registration context digest must contain between 1 and 128 characters.", nameof(value));
        }

        Value = value;
    }

    public string Value { get; }
    public override string ToString() => Value;
}
