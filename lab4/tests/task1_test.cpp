#include <lab4/primitive_root.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <set>
#include <vector>


using namespace crypto;
using namespace crypto::math;

class PrimitiveRootServiceTest : public ::testing::Test {
protected:
    const PrimitiveRootService service;
};

// ==============================================================================
// ТЕСТ 1: Критерий существования первообразных корней (Указание 1)
// ==============================================================================
TEST_F(PrimitiveRootServiceTest, HasPrimitiveRoots) {
    // n = 2, 4, p^k, 2 * p^k (p — нечетное простое) -> true
    std::vector<BigInt> valid_n = {
        2, 4,
        3, 5, 7, 11, 13, 17, 19, 23, // p
        9, 25, 27, 49, 125,          // p^k
        6, 10, 14, 18, 22, 50, 54,   // 2 * p^k
        65537,                       // простое Ферма <= 10^5
        78125,                       // 5^7 <= 10^5
        39366                        // 2 * 3^9 <= 10^5
    };
    for (const auto& n : valid_n) {
        EXPECT_TRUE(service.HasPrimitiveRoots(n))
            << "Primitive roots must exist for n = " << n;
    }

    // Все остальные n >= 2 -> false
    std::vector<BigInt> invalid_n = {
        8, 16, 32, 64,       // 2^j при j >= 3
        12, 20, 28, 36, 100, // 4 * p^k
        15, 21, 33, 35, 45,  // произведения разных нечетных простых
        30, 42, 60, 105,
        100000               // 2^5 * 5^5 <= 10^5
    };
    for (const auto& n : invalid_n) {
        EXPECT_FALSE(service.HasPrimitiveRoots(n))
            << "Primitive roots must NOT exist for n = " << n;
    }
}

// ==============================================================================
// ТЕСТ 2: Подсчет количества первообразных корней phi(phi(n))
// ==============================================================================
TEST_F(PrimitiveRootServiceTest, CountPrimitiveRootsWithoutFactors) {
    // Существующие случаи: phi(phi(n))
    EXPECT_EQ(service.CountPrimitiveRoots(2), BigInt(1));      // phi(1) = 1
    EXPECT_EQ(service.CountPrimitiveRoots(3), BigInt(1));      // phi(2) = 1
    EXPECT_EQ(service.CountPrimitiveRoots(4), BigInt(1));      // phi(2) = 1
    EXPECT_EQ(service.CountPrimitiveRoots(5), BigInt(2));      // phi(4) = 2
    EXPECT_EQ(service.CountPrimitiveRoots(6), BigInt(1));      // phi(2) = 1
    EXPECT_EQ(service.CountPrimitiveRoots(7), BigInt(2));      // phi(6) = 2
    EXPECT_EQ(service.CountPrimitiveRoots(9), BigInt(2));      // phi(6) = 2
    EXPECT_EQ(service.CountPrimitiveRoots(10), BigInt(2));     // phi(4) = 2
    EXPECT_EQ(service.CountPrimitiveRoots(11), BigInt(4));     // phi(10) = 4
    EXPECT_EQ(service.CountPrimitiveRoots(13), BigInt(4));     // phi(12) = 4
    EXPECT_EQ(service.CountPrimitiveRoots(25), BigInt(8));     // phi(20) = 8
    EXPECT_EQ(service.CountPrimitiveRoots(65537), BigInt(32768)); // phi(2^16) = 2^15
    EXPECT_EQ(service.CountPrimitiveRoots(78125), BigInt(25000)); // phi(4 * 5^6) = 25000

    // Несуществующие случаи -> 0
    for (const auto& n : {BigInt(8), BigInt(12), BigInt(15), BigInt(100000)}) {
        EXPECT_EQ(service.CountPrimitiveRoots(n), BigInt(0))
            << "Expected 0 primitive roots for n = " << n;
    }
}

TEST_F(PrimitiveRootServiceTest, CountPrimitiveRootsWithPrecomputedFactors) {
    // Примечание: передаются уникальные простые делители phi(n)
    {
        std::vector<BigInt> factors{2, 5};
        EXPECT_EQ(service.CountPrimitiveRoots(11, 10, factors), BigInt(4));
    }
    {
        std::vector<BigInt> factors{2, 3};
        EXPECT_EQ(service.CountPrimitiveRoots(13, 12, factors), BigInt(4));
    }
    {
        // n = 65537, phi(n) = 65536 = 2^16
        std::vector<BigInt> factors{2};
        EXPECT_EQ(service.CountPrimitiveRoots(65537, 65536, factors), BigInt(32768));
    }
    {
        // n = 15, phi(15) = 8 = 2^3, но корней не существует
        std::vector<BigInt> factors{2};
        EXPECT_EQ(service.CountPrimitiveRoots(15, 8, factors), BigInt(0));
    }
}

// ==============================================================================
// ТЕСТ 3: Проверка элемента на первообразность (Указание 2)
// ==============================================================================
TEST_F(PrimitiveRootServiceTest, IsPrimitiveRoot) {
    // n = 2
    EXPECT_TRUE(service.IsPrimitiveRoot(1, 2));
    EXPECT_FALSE(service.IsPrimitiveRoot(0, 2));

    // n = 4
    EXPECT_TRUE(service.IsPrimitiveRoot(3, 4));
    EXPECT_FALSE(service.IsPrimitiveRoot(1, 4));
    EXPECT_FALSE(service.IsPrimitiveRoot(2, 4));

    // n = 7 (корни: 3, 5)
    EXPECT_TRUE(service.IsPrimitiveRoot(3, 7));
    EXPECT_TRUE(service.IsPrimitiveRoot(5, 7));
    for (int g : {0, 1, 2, 4, 6}) {
        EXPECT_FALSE(service.IsPrimitiveRoot(g, 7));
    }

    // n = 9 (корни: 2, 5; элемент 6 не взаимно прост с 9)
    EXPECT_TRUE(service.IsPrimitiveRoot(2, 9));
    EXPECT_TRUE(service.IsPrimitiveRoot(5, 9));
    for (int g : {0, 1, 3, 4, 6, 7, 8}) {
        EXPECT_FALSE(service.IsPrimitiveRoot(g, 9));
    }

    // n = 65537: 3 — первообразный корень, 2 — нет (2 — квадратичный вычет mod 65537)
    EXPECT_TRUE(service.IsPrimitiveRoot(3, 65537));
    EXPECT_FALSE(service.IsPrimitiveRoot(2, 65537));

    // Перегрузка с предвычисленными факторами phi(n)
    std::vector<BigInt> factors_65536{2};
    EXPECT_TRUE(service.IsPrimitiveRoot(3, 65537, 65536, factors_65536));
    EXPECT_FALSE(service.IsPrimitiveRoot(2, 65537, 65536, factors_65536));

    // Для n без корней любое g возвращает false
    std::vector<BigInt> factors_8{2};
    for (int g = 0; g < 8; ++g) {
        EXPECT_FALSE(service.IsPrimitiveRoot(g, 8));
        EXPECT_FALSE(service.IsPrimitiveRoot(g, 15, 8, factors_8));
    }
}

// ==============================================================================
// ТЕСТ 4: Поиск первого первообразного корня
// ==============================================================================
TEST_F(PrimitiveRootServiceTest, FindFirstPrimitiveRoot) {
    // Существующие случаи
    for (const auto& n : {BigInt(2), BigInt(3), BigInt(4), BigInt(6), BigInt(9), BigInt(25), BigInt(65537)}) {
        auto root = service.FindFirstPrimitiveRoot(n);
        ASSERT_TRUE(root.has_value()) << "Expected a primitive root for n = " << n;
        EXPECT_TRUE(service.IsPrimitiveRoot(*root, n))
            << "Returned value " << *root << " is not a primitive root mod " << n;
    }

    // Для n с единственным корнем значение однозначно
    EXPECT_EQ(service.FindFirstPrimitiveRoot(2), BigInt(1));
    EXPECT_EQ(service.FindFirstPrimitiveRoot(4), BigInt(3));
    EXPECT_EQ(service.FindFirstPrimitiveRoot(6), BigInt(5));

    // Перегрузка с факторами
    std::vector<BigInt> factors_12{2, 3};
    auto root_13 = service.FindFirstPrimitiveRoot(13, 12, factors_12);
    ASSERT_TRUE(root_13.has_value());
    EXPECT_TRUE(service.IsPrimitiveRoot(*root_13, 13, 12, factors_12));

    // Несуществующие случаи -> std::nullopt
    EXPECT_FALSE(service.FindFirstPrimitiveRoot(8).has_value());
    EXPECT_FALSE(service.FindFirstPrimitiveRoot(15).has_value());
    EXPECT_FALSE(service.FindFirstPrimitiveRoot(100000).has_value());

    std::vector<BigInt> factors_8{2};
    EXPECT_FALSE(service.FindFirstPrimitiveRoot(15, 8, factors_8).has_value());
}

// ==============================================================================
// ТЕСТ 5: Поиск всех первообразных корней (Указание 3)
// ==============================================================================
TEST_F(PrimitiveRootServiceTest, FindAllPrimitiveRootsExactSets) {
    auto expect_roots = [this](const BigInt& n, std::vector<BigInt> expected) {
        auto actual = service.FindAllPrimitiveRoots(n);
        std::sort(actual.begin(), actual.end());
        std::sort(expected.begin(), expected.end());
        EXPECT_EQ(actual, expected) << "Mismatch in primitive roots for n = " << n;
    };

    expect_roots(2,  {1});
    expect_roots(3,  {2});
    expect_roots(4,  {3});
    expect_roots(5,  {2, 3});
    expect_roots(6,  {5});
    expect_roots(7,  {3, 5});
    expect_roots(9,  {2, 5});
    expect_roots(10, {3, 7});
    expect_roots(11, {2, 6, 7, 8});
    expect_roots(13, {2, 6, 7, 11});
    expect_roots(14, {3, 5});
    expect_roots(18, {5, 11});
    expect_roots(25, {2, 3, 8, 12, 13, 17, 22, 23});

    // Несуществующие случаи -> пустой вектор
    expect_roots(8,  {});
    expect_roots(12, {});
    expect_roots(15, {});
    expect_roots(100000, {});
}

TEST_F(PrimitiveRootServiceTest, FindAllPrimitiveRootsWithFactorsAndLargeN) {
    // n = 13, phi(13) = 12, factors = {2, 3}
    {
        std::vector<BigInt> factors{2, 3};
        auto roots = service.FindAllPrimitiveRoots(13, 12, factors);
        std::sort(roots.begin(), roots.end());
        EXPECT_EQ(roots, (std::vector<BigInt>{2, 6, 7, 11}));
    }

    // Демонстрация на масштабе n <= 10^5: n = 65537
    {
        std::vector<BigInt> factors{2};
        auto roots = service.FindAllPrimitiveRoots(65537, 65536, factors);
        ASSERT_EQ(roots.size(), 32768U);

        // Проверяем уникальность и выборочную первообразность
        std::set<BigInt> unique_roots(roots.begin(), roots.end());
        EXPECT_EQ(unique_roots.size(), 32768U);
        EXPECT_TRUE(unique_roots.contains(BigInt(3)));
        EXPECT_FALSE(unique_roots.contains(BigInt(2)));
    }
}

// ==============================================================================
// ТЕСТ 6: Перекрестная проверка консистентности всех методов для n in [2..60]
// ==============================================================================
TEST_F(PrimitiveRootServiceTest, CrossMethodConsistency) {
    for (int n_int = 2; n_int <= 60; ++n_int) {
        BigInt n(n_int);
        bool has_roots = service.HasPrimitiveRoots(n);
        BigInt count = service.CountPrimitiveRoots(n);
        auto first_root = service.FindFirstPrimitiveRoot(n);
        auto all_roots = service.FindAllPrimitiveRoots(n);

        if (!has_roots) {
            EXPECT_EQ(count, BigInt(0));
            EXPECT_FALSE(first_root.has_value());
            EXPECT_TRUE(all_roots.empty());
            for (int g = 1; g < n_int; ++g) {
                EXPECT_FALSE(service.IsPrimitiveRoot(g, n));
            }
            continue;
        }

        EXPECT_GT(count, BigInt(0));
        ASSERT_TRUE(first_root.has_value());
        EXPECT_EQ(BigInt(all_roots.size()), count);

        std::set<BigInt> roots_set(all_roots.begin(), all_roots.end());
        EXPECT_EQ(roots_set.size(), all_roots.size()) << "Duplicate roots for n = " << n;
        EXPECT_TRUE(roots_set.contains(*first_root));

        // Полный перебор g in [1..n-1] должен дать ровно то же множество
        for (int g = 1; g < n_int; ++g) {
            bool is_root = service.IsPrimitiveRoot(g, n);
            EXPECT_EQ(is_root, roots_set.contains(BigInt(g)))
                << "Inconsistency for g = " << g << ", n = " << n;
        }
    }
}
