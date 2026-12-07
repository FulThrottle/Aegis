using System.Security.Cryptography;
using Aegis.Application.Abstractions.Cryptography;

namespace Aegis.Infrastructure.Cryptography;

public sealed class DotNetSecureRandomProvider : ISecureRandomProvider
{
    public byte[] GetBytes(int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, "Length cannot be negative.");
        }

        return RandomNumberGenerator.GetBytes(length);
    }
}
