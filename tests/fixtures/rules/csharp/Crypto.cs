// Test cases for src/zazil/rules/csharp/crypto.yaml.
using System.Security.Cryptography;
using System.Text;

namespace Zazil.Cases;

public class CryptoCases
{
    public byte[] Encrypt(byte[] plain)
    {
        using var aes = Aes.Create();
        // ruleid: zazil.csharp.hardcoded-crypto-key
        aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
        // ruleid: zazil.csharp.static-iv
        aes.IV = new byte[16];
        // ruleid: zazil.csharp.static-iv
        aes.IV = Encoding.ASCII.GetBytes("fedcba9876543210");
        // ruleid: zazil.csharp.broken-cipher
        aes.Mode = CipherMode.ECB;
        // ok: zazil.csharp.hardcoded-crypto-key
        aes.Key = RandomNumberGenerator.GetBytes(32);
        // ok: zazil.csharp.static-iv
        aes.GenerateIV();
        // ok: zazil.csharp.broken-cipher
        aes.Mode = CipherMode.CBC;
        return aes.EncryptCbc(plain, aes.IV);
    }

    public void Hashes(byte[] data)
    {
        // ruleid: zazil.csharp.weak-hash
        var md5 = MD5.HashData(data);
        // ruleid: zazil.csharp.weak-hash
        using var sha1 = SHA1.Create();
        // ok: zazil.csharp.weak-hash
        var sha256 = SHA256.HashData(data);
        // ruleid: zazil.csharp.broken-cipher
        using var des = DES.Create();
        // ruleid: zazil.csharp.broken-cipher
        using var tdes = TripleDES.Create();
    }

    public string GenerateToken()
    {
        // ruleid: zazil.csharp.insecure-random
        var rng = new Random();
        return rng.Next().ToString("x");
    }

    public void Delays()
    {
        // ruleid: zazil.csharp.insecure-random
        var otpCode = Random.Shared.Next(100000, 999999);
        // ok: zazil.csharp.insecure-random
        var delay = new Random().Next(100, 500);
        // ok: zazil.csharp.insecure-random
        var otp = RandomNumberGenerator.GetInt32(100000, 1000000);
    }
}
