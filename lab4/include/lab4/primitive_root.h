#ifndef MAI_CB_2026_PRIMITIVE_ROOT_H
#define MAI_CB_2026_PRIMITIVE_ROOT_H

#include <lab2/math.h>

#include <optional>
#include <span>
#include <vector>


namespace crypto::math {

    class PrimitiveRootService {
    public:
        PrimitiveRootService() = default;

    public:
        ~PrimitiveRootService() = default;

    public:
        auto HasPrimitiveRoots(
            BigInt n
        ) const -> bool;

        auto CountPrimitiveRoots(
            BigInt n
        ) const -> BigInt;

        auto CountPrimitiveRoots(
            const BigInt &n,
            const BigInt &phi_n,
            std::span<const BigInt> phi_n_factors
        ) const -> BigInt;

        auto IsPrimitiveRoot(
            BigInt g,
            BigInt n
        ) const -> bool;

        auto IsPrimitiveRoot(
            BigInt g,
            const BigInt &n,
            const BigInt &phi_n,
            std::span<const BigInt> phi_n_factors
        ) const -> bool;

        auto FindFirstPrimitiveRoot(
            BigInt n
        ) const -> std::optional<BigInt>;

        auto FindFirstPrimitiveRoot(
            const BigInt &n,
            const BigInt &phi_n,
            std::span<const BigInt> phi_n_factors
        ) const -> std::optional<BigInt>;

        auto FindAllPrimitiveRoots(
            BigInt n
        ) const -> std::vector<BigInt>;

        auto FindAllPrimitiveRoots(
            const BigInt &n,
            const BigInt &phi_n,
            std::span<const BigInt> phi_n_factors
        ) const -> std::vector<BigInt>;
    };

} // namespace crypto::math

#endif //MAI_CB_2026_PRIMITIVE_ROOT_H
