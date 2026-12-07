#ifndef MAI_CB_2026_DIFFIE_HELLMAN_H
#define MAI_CB_2026_DIFFIE_HELLMAN_H

#include <lab2/primality_test.h>


namespace crypto::dh {

    struct DHParameters {
        BigInt p;
        BigInt g;
    };

    struct DHKeyPair {
        BigInt private_key;
        BigInt public_key;
    };

    class DiffieHellmanService {
    public:
        class ParameterGenerator {
        public:
            ParameterGenerator(
                primality::PrimalityTestType test_type,
                double min_probability,
                std::size_t bit_length
            );

        public:
            auto GenerateParameters() const -> DHParameters;

        private:
            primality::PrimalityTestType test_type_;
            double min_probability_;
            std::size_t bit_length_;
        };

    public:
        DiffieHellmanService(
            primality::PrimalityTestType test_type,
            double min_probability,
            std::size_t bit_length
        );

    public:
        auto GenerateKeyPair(
            const DHParameters &parameters
        ) const -> DHKeyPair;

        auto ComputeSharedSecret(
            const DHParameters &parameters,
            const BigInt &private_key,
            const BigInt &peer_public_key
        ) const -> BigInt;

    public:
        auto GetParameterGenerator() const -> const ParameterGenerator &;

    private:
        ParameterGenerator parameter_generator_;
    };

} // namespace crypto::dh

#endif //MAI_CB_2026_DIFFIE_HELLMAN_H
