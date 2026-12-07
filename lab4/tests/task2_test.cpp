#include <lab4/diffie_hellman.h>
#include <lab4/key_derivation.h>

#include <gtest/gtest.h>

#include <iterator>
#include <memory>
#include <vector>


using namespace crypto;
using namespace crypto::math;
using namespace crypto::primality;
using namespace crypto::dh;
using namespace crypto::kdf;

namespace {

    auto BigIntToBytes(const BigInt &value) -> std::vector<std::uint8_t> {
        if (value == 0) {
            return {0};
        }
        std::vector<std::uint8_t> bytes;
        boost::multiprecision::export_bits(value, std::back_inserter(bytes), 8);
        return bytes;
    }

} // namespace

// ==============================================================================
// ТЕСТЫ 1: DiffieHellmanService и ParameterGenerator (Параметризованные)
// ==============================================================================

class DiffieHellmanParameterizedTest
    : public ::testing::TestWithParam<PrimalityTestType> {
protected:
    // Небольшая длина для быстрого прохождения юнит-тестов
    std::size_t bit_length = 128;
    double min_probability = 0.999;
};

TEST_P(DiffieHellmanParameterizedTest, ParameterGenerationProducesValidGroup) {
    DiffieHellmanService dh(GetParam(), min_probability, bit_length);
    DHParameters params = dh.GetParameterGenerator().GenerateParameters();

    // Модуль p должен быть простым и больше 2
    EXPECT_GT(params.p, BigInt(2));
    MillerRabinTest mr_test;
    EXPECT_TRUE(mr_test.IsPrime(params.p, 0.999))
        << "Generated DH modulus p is not prime!";

    // Битовая длина p должна соответствовать запрошенной
    EXPECT_EQ(boost::multiprecision::msb(params.p) + 1, bit_length);

    // Генератор g должен лежать в (1, p) и удовлетворять g^(p-1) == 1 mod p
    EXPECT_GT(params.g, BigInt(1));
    EXPECT_LT(params.g, params.p);
    EXPECT_EQ(PowMod(params.g, params.p - 1, params.p), BigInt(1));
    EXPECT_NE(PowMod(params.g, 2, params.p), BigInt(1));
}

TEST_P(DiffieHellmanParameterizedTest, KeyPairGenerationFollowsDHMath) {
    DiffieHellmanService dh(GetParam(), min_probability, bit_length);
    DHParameters params = dh.GetParameterGenerator().GenerateParameters();

    DHKeyPair alice = dh.GenerateKeyPair(params);
    DHKeyPair bob = dh.GenerateKeyPair(params);

    // Приватный ключ в допустимом диапазоне [1, p - 1]
    EXPECT_GT(alice.private_key, BigInt(0));
    EXPECT_LT(alice.private_key, params.p);

    // Публичный ключ строго равен g^private_key mod p
    EXPECT_EQ(alice.public_key, PowMod(params.g, alice.private_key, params.p));
    EXPECT_EQ(bob.public_key, PowMod(params.g, bob.private_key, params.p));

    // Две независимые генерации должны давать разные ключи
    EXPECT_NE(alice.private_key, bob.private_key);
    EXPECT_NE(alice.public_key, bob.public_key);
}

TEST_P(DiffieHellmanParameterizedTest, SharedSecretMatchesForBothParties) {
    DiffieHellmanService dh(GetParam(), min_probability, bit_length);
    DHParameters params = dh.GetParameterGenerator().GenerateParameters();

    DHKeyPair alice = dh.GenerateKeyPair(params);
    DHKeyPair bob = dh.GenerateKeyPair(params);
    DHKeyPair eve = dh.GenerateKeyPair(params);

    BigInt alice_secret = dh.ComputeSharedSecret(params, alice.private_key, bob.public_key);
    BigInt bob_secret = dh.ComputeSharedSecret(params, bob.private_key, alice.public_key);

    // Общий секрет Алисы и Боба должен совпадать
    EXPECT_EQ(alice_secret, bob_secret);
    EXPECT_GT(alice_secret, BigInt(0));
    EXPECT_LT(alice_secret, params.p);

    // Проверка по определению: g^(a * b) mod p
    BigInt direct_secret = PowMod(params.g, alice.private_key * bob.private_key, params.p);
    EXPECT_EQ(alice_secret, direct_secret);

    // Секрет со сторонним ключом Евы не должен совпадать
    BigInt eve_secret = dh.ComputeSharedSecret(params, eve.private_key, alice.public_key);
    EXPECT_NE(alice_secret, eve_secret);
}

INSTANTIATE_TEST_SUITE_P(
    DiffieHellmanPrimalityTypes,
    DiffieHellmanParameterizedTest,
    ::testing::Values(
        PrimalityTestType::Fermat,
        PrimalityTestType::SolovayStrassen,
        PrimalityTestType::MillerRabin
    ),
    [](const ::testing::TestParamInfo<PrimalityTestType> &info) {
        switch (info.param) {
            case PrimalityTestType::Fermat: return "Fermat";
            case PrimalityTestType::SolovayStrassen: return "SolovayStrassen";
            case PrimalityTestType::MillerRabin: return "MillerRabin";
            default: return "Unknown";
        }
    }
);

// ==============================================================================
// ТЕСТ 2: Эталонный вектор Диффи–Хеллмана (детерминированная проверка)
// ==============================================================================
TEST(DiffieHellmanVectorTest, KnownTextbookVector) {
    DiffieHellmanService dh(PrimalityTestType::MillerRabin, 0.99, 64);

    // Классический пример: p = 23, g = 5, a = 6 -> A = 8, b = 15 -> B = 19, S = 2
    DHParameters params{.p = BigInt(23), .g = BigInt(5)};
    BigInt alice_priv(6);
    BigInt alice_pub(8);
    BigInt bob_priv(15);
    BigInt bob_pub(19);

    EXPECT_EQ(PowMod(params.g, alice_priv, params.p), alice_pub);
    EXPECT_EQ(PowMod(params.g, bob_priv, params.p), bob_pub);

    EXPECT_EQ(dh.ComputeSharedSecret(params, alice_priv, bob_pub), BigInt(2));
    EXPECT_EQ(dh.ComputeSharedSecret(params, bob_priv, alice_pub), BigInt(2));
}

// ==============================================================================
// ТЕСТЫ 3: Key Derivation Function (IKeyDerivationFunction / TruncationKDF)
// ==============================================================================
class KeyDerivationTest : public ::testing::Test {
protected:
    std::unique_ptr<IKeyDerivationFunction> kdf = std::make_unique<TruncationKDF>();
};

TEST_F(KeyDerivationTest, ProducesExactRequestedKeySizes) {
    std::vector<std::uint8_t> long_secret(64);
    for (std::size_t i = 0; i < long_secret.size(); ++i) {
        long_secret[i] = static_cast<std::uint8_t>(i + 1);
    }

    // Размеры ключей для DES (8) и Rijndael (16, 24, 32) + крайний случай (0)
    for (std::uint64_t key_size : {0ULL, 8ULL, 16ULL, 24ULL, 32ULL}) {
        auto derived = kdf->DeriveKey(long_secret, key_size);
        EXPECT_EQ(derived.size(), key_size)
            << "Derived key size mismatch for requested bytes = " << key_size;
    }

    // Проверка случая, когда входной секрет короче запрашиваемого ключа
    std::vector<std::uint8_t> short_secret{0x11, 0x22, 0x33, 0x44};
    auto stretched_or_padded = kdf->DeriveKey(short_secret, 16);
    EXPECT_EQ(stretched_or_padded.size(), 16U);
}

TEST_F(KeyDerivationTest, IsDeterministicAndSupportsSaltAndInfo) {
    std::vector<std::uint8_t> input_key(32, 0xAB);
    std::vector<std::uint8_t> salt{0x01, 0x02, 0x03};
    std::vector<std::uint8_t> info{'R', 'i', 'j', 'n', 'd', 'a', 'e', 'l'};

    auto k1 = kdf->DeriveKey(input_key, 16);
    auto k2 = kdf->DeriveKey(input_key, 16);
    EXPECT_EQ(k1, k2);

    auto k_ctx_1 = kdf->DeriveKey(input_key, 16, salt, info);
    auto k_ctx_2 = kdf->DeriveKey(input_key, 16, salt, info);
    EXPECT_EQ(k_ctx_1, k_ctx_2);
    EXPECT_EQ(k_ctx_1.size(), 16U);

    // Разные входные секреты дают разные ключи
    std::vector<std::uint8_t> other_input(32, 0xCD);
    EXPECT_NE(kdf->DeriveKey(other_input, 16), k1);
}

// ==============================================================================
// ТЕСТ 4: Интеграция DH + TruncationKDF для ключей DES и Rijndael
// ==============================================================================
TEST(DiffieHellmanKDFIntegrationTest, BothPartiesDeriveIdenticalSymmetricKeys) {
    DiffieHellmanService dh(PrimalityTestType::MillerRabin, 0.999, 256);
    TruncationKDF kdf;

    DHParameters params = dh.GetParameterGenerator().GenerateParameters();
    DHKeyPair alice = dh.GenerateKeyPair(params);
    DHKeyPair bob = dh.GenerateKeyPair(params);

    BigInt alice_shared = dh.ComputeSharedSecret(params, alice.private_key, bob.public_key);
    BigInt bob_shared = dh.ComputeSharedSecret(params, bob.private_key, alice.public_key);
    ASSERT_EQ(alice_shared, bob_shared);

    auto alice_bytes = BigIntToBytes(alice_shared);
    auto bob_bytes = BigIntToBytes(bob_shared);

    // DES (8 байт) и Rijndael (16, 24, 32 байта)
    for (std::uint64_t sym_key_bytes : {8ULL, 16ULL, 24ULL, 32ULL}) {
        auto alice_key = kdf.DeriveKey(alice_bytes, sym_key_bytes);
        auto bob_key = kdf.DeriveKey(bob_bytes, sym_key_bytes);

        EXPECT_EQ(alice_key.size(), sym_key_bytes);
        EXPECT_EQ(alice_key, bob_key)
            << "Derived symmetric keys differ for size " << sym_key_bytes;
    }
}
