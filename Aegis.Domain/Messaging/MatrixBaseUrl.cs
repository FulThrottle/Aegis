namespace Aegis.Domain.Messaging;

public readonly record struct MatrixBaseUrl
{
    public MatrixBaseUrl(Uri value)
    {
        if (!value.IsAbsoluteUri)
        {
            throw new ArgumentException("Matrix base URL must be absolute.", nameof(value));
        }

        if (value.Scheme is not ("http" or "https"))
        {
            throw new ArgumentException("Matrix base URL must use HTTP or HTTPS.", nameof(value));
        }

        Value = value;
    }

    public Uri Value { get; }

    public override string ToString() => Value.ToString();
}
