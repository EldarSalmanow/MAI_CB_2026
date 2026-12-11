#include <lab4/diffie_hellman.h>

#include <lab4/primitive_root.h>

#include <array>


namespace crypto::dh {

    DiffieHellmanService::ParameterGenerator::ParameterGenerator(
        primality::PrimalityTestType test_type,
        double min_probability,
        std::size_t bit_length
    ) : test_type_(test_type),
        min_probability_(min_probability),
        bit_length_(bit_length) {}

    auto DiffieHellmanService::ParameterGenerator::GenerateParameters() const -> DHParameters {
        const auto primality_test = primality::PrimalityTestFactory::CreatePrimalityTest(test_type_);

        BigInt q, p;
        do {
            q = math::GenerateRandomOddWithBitLength(bit_length_ - 1);

            p = 2 * q + 1;
        } while (!primality_test->IsPrime(q, min_probability_) ||
                 !primality_test->IsPrime(p, min_probability_));

        const math::PrimitiveRootService primitive_roots_service;

        const std::array<BigInt, 2> factors{2, q};

        const auto g = primitive_roots_service.FindFirstPrimitiveRoot(p, p - 1, factors);

        return DHParameters {
            .p = p,
            .g = g.value()
        };
    }

    DiffieHellmanService::DiffieHellmanService(
        primality::PrimalityTestType test_type,
        double min_probability,
        std::size_t bit_length
    ) : parameter_generator_(test_type, min_probability, bit_length) {}

    auto DiffieHellmanService::GenerateKeyPair(const DHParameters &parameters) const -> DHKeyPair {
        const BigInt &p = parameters.p, &g = parameters.g;

        BigInt x;
        do {
            x = math::GenerateRandomInRange(2, p - 2);
        } while (x == (p - 1) / 2);

        return DHKeyPair {
            .private_key = x,
            .public_key = math::PowMod(g, x, p)
        };
    }

    auto DiffieHellmanService::ComputeSharedSecret(
        const DHParameters &parameters,
        const BigInt &private_key,
        const BigInt &peer_public_key
    ) const -> BigInt {
        return math::PowMod(peer_public_key, private_key, parameters.p);
    }

    auto DiffieHellmanService::GetParameterGenerator() const -> const ParameterGenerator & {
        return parameter_generator_;
    }

}
