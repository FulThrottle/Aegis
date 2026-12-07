using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;

namespace Aegis.Infrastructure.Cryptography;

public sealed class ProtectedKeyMaterialProtector : IKeyMaterialProtector
{
    private static readonly AlgorithmName ProtectionAlgorithmName = new("DPAPI-CURRENT-USER");

    private readonly IAuthenticationService _authenticationService;

    public ProtectedKeyMaterialProtector(IAuthenticationService authenticationService)
    {
        _authenticationService = authenticationService;
    }

    public async Task<EncryptionResult> ProtectAsync(
        KeyId keyId,
        byte[] keyMaterial,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyMaterial);
        cancellationToken.ThrowIfCancellationRequested();

        if (keyMaterial.Length == 0)
        {
            return EncryptionResult.InvalidKey("Key material cannot be empty.");
        }

        var authenticationResult = await _authenticationService.AuthenticateAsync(
            new AuthenticationRequest("Authenticate before protecting local key material."),
            cancellationToken);

        if (!authenticationResult.Succeeded)
        {
            return MapEncryptionAuthenticationFailure(authenticationResult);
        }

        try
        {
            var protectedKeyMaterial = CurrentUserDataProtection.Protect(
                keyMaterial,
                CreateEntropy(keyId));

            return EncryptionResult.Success(
                protectedKeyMaterial,
                [],
                [],
                EncryptedPayloadVersion.Current,
                ProtectionAlgorithmName);
        }
        catch (CryptographicException ex)
        {
            return EncryptionResult.InternalError(ex.Message);
        }
    }

    public async Task<DecryptionResult> UnprotectAsync(
        KeyId keyId,
        byte[] protectedKeyMaterial,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(protectedKeyMaterial);
        cancellationToken.ThrowIfCancellationRequested();

        if (protectedKeyMaterial.Length == 0)
        {
            return DecryptionResult.InvalidPayload("Protected key material cannot be empty.");
        }

        var authenticationResult = await _authenticationService.AuthenticateAsync(
            new AuthenticationRequest("Authenticate before unlocking local key material."),
            cancellationToken);

        if (!authenticationResult.Succeeded)
        {
            return MapDecryptionAuthenticationFailure(authenticationResult);
        }

        try
        {
            var keyMaterial = CurrentUserDataProtection.Unprotect(
                protectedKeyMaterial,
                CreateEntropy(keyId));

            return DecryptionResult.Success(keyMaterial);
        }
        catch (CryptographicException)
        {
            return DecryptionResult.AuthenticationFailed("Protected key material could not be unprotected.");
        }
    }

    private static byte[] CreateEntropy(KeyId keyId) =>
        Encoding.UTF8.GetBytes($"Aegis.KeyMaterial.{keyId.Value}");

    private static EncryptionResult MapEncryptionAuthenticationFailure(AuthenticationResult authenticationResult) =>
        authenticationResult.Status == AuthenticationStatus.Cancelled
            ? EncryptionResult.Cancelled(authenticationResult.FailureReason ?? "Key material protection was cancelled.")
            : EncryptionResult.AuthenticationFailed(authenticationResult.FailureReason ?? "Key material protection was denied.");

    private static DecryptionResult MapDecryptionAuthenticationFailure(AuthenticationResult authenticationResult) =>
        authenticationResult.Status == AuthenticationStatus.Cancelled
            ? DecryptionResult.Cancelled(authenticationResult.FailureReason ?? "Key material unlock was cancelled.")
            : DecryptionResult.AuthenticationFailed(authenticationResult.FailureReason ?? "Key material unlock was denied.");

    internal static class CurrentUserDataProtection
    {
        public static byte[] Protect(byte[] plaintext, byte[] entropy)
        {
            var plaintextBlob = DataBlob.FromBytes(plaintext);
            var entropyBlob = DataBlob.FromBytes(entropy);
            var protectedBlob = default(DataBlob);

            try
            {
                if (!CryptProtectData(ref plaintextBlob, null, ref entropyBlob, IntPtr.Zero, IntPtr.Zero, 0, out protectedBlob))
                {
                    throw new CryptographicException(Marshal.GetLastWin32Error());
                }

                return protectedBlob.ToArray();
            }
            finally
            {
                plaintextBlob.FreeHGlobal(zeroMemory: true);
                entropyBlob.FreeHGlobal(zeroMemory: false);
                protectedBlob.FreeLocal(zeroMemory: false);
            }
        }

        public static byte[] Unprotect(byte[] protectedPayload, byte[] entropy)
        {
            var protectedBlob = DataBlob.FromBytes(protectedPayload);
            var entropyBlob = DataBlob.FromBytes(entropy);
            var plaintextBlob = default(DataBlob);

            try
            {
                if (!CryptUnprotectData(ref protectedBlob, IntPtr.Zero, ref entropyBlob, IntPtr.Zero, IntPtr.Zero, 0, out plaintextBlob))
                {
                    throw new CryptographicException(Marshal.GetLastWin32Error());
                }

                return plaintextBlob.ToArray();
            }
            finally
            {
                protectedBlob.FreeHGlobal(zeroMemory: false);
                entropyBlob.FreeHGlobal(zeroMemory: false);
                plaintextBlob.FreeLocal(zeroMemory: true);
            }
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CryptProtectData(
            ref DataBlob dataIn,
            string? description,
            ref DataBlob optionalEntropy,
            IntPtr reserved,
            IntPtr promptStruct,
            int flags,
            out DataBlob dataOut);

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CryptUnprotectData(
            ref DataBlob dataIn,
            IntPtr description,
            ref DataBlob optionalEntropy,
            IntPtr reserved,
            IntPtr promptStruct,
            int flags,
            out DataBlob dataOut);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr memory);

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob
        {
            public int Count;
            public IntPtr Data;

            public static DataBlob FromBytes(byte[] bytes)
            {
                var blob = new DataBlob
                {
                    Count = bytes.Length,
                    Data = Marshal.AllocHGlobal(bytes.Length)
                };

                Marshal.Copy(bytes, 0, blob.Data, bytes.Length);

                return blob;
            }

            public readonly byte[] ToArray()
            {
                if (Count == 0 || Data == IntPtr.Zero)
                {
                    return [];
                }

                var bytes = new byte[Count];
                Marshal.Copy(Data, bytes, 0, Count);

                return bytes;
            }

            public void FreeHGlobal(bool zeroMemory)
            {
                Free(zeroMemory, useLocalFree: false);
            }

            public void FreeLocal(bool zeroMemory)
            {
                Free(zeroMemory, useLocalFree: true);
            }

            private void Free(bool zeroMemory, bool useLocalFree)
            {
                if (Data == IntPtr.Zero)
                {
                    return;
                }

                if (zeroMemory && Count > 0)
                {
                    var zeros = new byte[Count];
                    Marshal.Copy(zeros, 0, Data, Count);
                }

                if (useLocalFree)
                {
                    _ = LocalFree(Data);
                }
                else
                {
                    Marshal.FreeHGlobal(Data);
                }

                Data = IntPtr.Zero;
                Count = 0;
            }
        }
    }
}
