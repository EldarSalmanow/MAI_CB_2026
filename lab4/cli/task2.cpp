#include <lab4/diffie_hellman.h>
#include <lab4/key_derivation.h>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>


using namespace crypto;
using namespace crypto::math;
using namespace crypto::primality;
using namespace crypto::dh;
using namespace crypto::kdf;

namespace {

    constexpr std::size_t kDHBitLength = 256;
    constexpr double kPrimalityProb = 0.999;

    auto BigIntToBytes(const BigInt &value) -> std::vector<std::uint8_t> {
        if (value == 0) {
            return {0};
        }
        std::vector<std::uint8_t> bytes;
        boost::multiprecision::export_bits(value, std::back_inserter(bytes), 8);
        return bytes;
    }

    auto BytesToBigInt(std::span<const std::uint8_t> bytes) -> BigInt {
        if (bytes.empty()) {
            return BigInt(0);
        }
        BigInt value;
        boost::multiprecision::import_bits(value, bytes.begin(), bytes.end(), 8);
        return value;
    }

    auto BytesToHex(std::span<const std::uint8_t> bytes) -> std::string {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (std::uint8_t b : bytes) {
            oss << std::setw(2) << static_cast<int>(b);
        }
        return oss.str();
    }

    void WriteExact(HANDLE pipe, const void *data, DWORD size) {
        const auto *ptr = static_cast<const std::uint8_t *>(data);
        DWORD total_written = 0;
        while (total_written < size) {
            DWORD written = 0;
            if (!WriteFile(pipe, ptr + total_written, size - total_written, &written, nullptr) || written == 0) {
                throw std::runtime_error("WriteFile failed with Windows error: " + std::to_string(GetLastError()));
            }
            total_written += written;
        }
    }

    void ReadExact(HANDLE pipe, void *data, DWORD size) {
        auto *ptr = static_cast<std::uint8_t *>(data);
        DWORD total_read = 0;
        while (total_read < size) {
            DWORD read = 0;
            if (!ReadFile(pipe, ptr + total_read, size - total_read, &read, nullptr) || read == 0) {
                throw std::runtime_error("ReadFile failed with Windows error: " + std::to_string(GetLastError()));
            }
            total_read += read;
        }
    }

    void SendBytes(HANDLE pipe, std::span<const std::uint8_t> data) {
        auto len = static_cast<std::uint32_t>(data.size());
        WriteExact(pipe, &len, sizeof(len));
        if (len > 0) {
            WriteExact(pipe, data.data(), len);
        }
    }

    auto ReceiveBytes(HANDLE pipe) -> std::vector<std::uint8_t> {
        std::uint32_t len = 0;
        ReadExact(pipe, &len, sizeof(len));
        std::vector<std::uint8_t> buffer(len);
        if (len > 0) {
            ReadExact(pipe, buffer.data(), len);
        }
        return buffer;
    }

    void SendBigInt(HANDLE pipe, const BigInt &value) {
        auto bytes = BigIntToBytes(value);
        SendBytes(pipe, bytes);
    }

    auto ReceiveBigInt(HANDLE pipe) -> BigInt {
        auto bytes = ReceiveBytes(pipe);
        return BytesToBigInt(bytes);
    }

    struct DerivedSymmetricKeys {
        std::vector<std::uint8_t> des_64;
        std::vector<std::uint8_t> rijndael_128;
        std::vector<std::uint8_t> rijndael_192;
        std::vector<std::uint8_t> rijndael_256;
    };

    auto DeriveAllKeys(const BigInt &shared_secret, const IKeyDerivationFunction &kdf) -> DerivedSymmetricKeys {
        auto secret_bytes = BigIntToBytes(shared_secret);
        return DerivedSymmetricKeys{
            .des_64 = kdf.DeriveKey(secret_bytes, 8),
            .rijndael_128 = kdf.DeriveKey(secret_bytes, 16),
            .rijndael_192 = kdf.DeriveKey(secret_bytes, 24),
            .rijndael_256 = kdf.DeriveKey(secret_bytes, 32)
        };
    }

    // ==========================================================================
    // ПРОЦЕСС 2: Bob (Дочерний процесс)
    // ==========================================================================
    int RunBobProcess(const std::string &pipe_name) {
        DWORD pid = GetCurrentProcessId();
        std::cout << "[Bob | PID=" << pid << "] Started. Connecting to pipe: " << pipe_name << "\n";

        HANDLE pipe = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt < 10; ++attempt) {
            pipe = CreateFileA(
                pipe_name.c_str(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                nullptr,
                OPEN_EXISTING,
                0,
                nullptr
            );
            if (pipe != INVALID_HANDLE_VALUE) {
                break;
            }
            if (GetLastError() == ERROR_PIPE_BUSY) {
                WaitNamedPipeA(pipe_name.c_str(), 1000);
            } else {
                Sleep(50);
            }
        }

        if (pipe == INVALID_HANDLE_VALUE) {
            std::cerr << "[Bob | PID=" << pid << "] Failed to connect to pipe. Error: " << GetLastError() << "\n";
            return 1;
        }

        try {
            DiffieHellmanService dh(PrimalityTestType::MillerRabin, kPrimalityProb, kDHBitLength);
            TruncationKDF kdf;

            // 1. Получаем открытые параметры (p, g) и публичный ключ Алисы (A)
            DHParameters params{
                .p = ReceiveBigInt(pipe),
                .g = ReceiveBigInt(pipe)
            };
            BigInt alice_public = ReceiveBigInt(pipe);

            // 2. Генерируем ключевую пару Боба (b, B) и отправляем B Алисе
            DHKeyPair bob_keys = dh.GenerateKeyPair(params);
            SendBigInt(pipe, bob_keys.public_key);

            // 3. Вычисляем общий секрет и ключи симметричных алгоритмов
            BigInt bob_shared = dh.ComputeSharedSecret(params, bob_keys.private_key, alice_public);
            DerivedSymmetricKeys keys = DeriveAllKeys(bob_shared, kdf);

            std::cout << "[Bob | PID=" << pid << "] Shared secret computed.\n"
                      << "  DES (64-bit)       : " << BytesToHex(keys.des_64) << "\n"
                      << "  Rijndael (128-bit) : " << BytesToHex(keys.rijndael_128) << "\n"
                      << "  Rijndael (192-bit) : " << BytesToHex(keys.rijndael_192) << "\n"
                      << "  Rijndael (256-bit) : " << BytesToHex(keys.rijndael_256) << "\n";

            // 4. Отправляем вычисленные ключи Алисе исключительно для автопроверки требований ЛР
            SendBytes(pipe, keys.des_64);
            SendBytes(pipe, keys.rijndael_128);
            SendBytes(pipe, keys.rijndael_192);
            SendBytes(pipe, keys.rijndael_256);

            FlushFileBuffers(pipe);
            CloseHandle(pipe);
            return 0;
        } catch (const std::exception &ex) {
            std::cerr << "[Bob | PID=" << pid << "] Error: " << ex.what() << "\n";
            CloseHandle(pipe);
            return 1;
        }
    }

    // ==========================================================================
    // ПРОЦЕСС 1: Alice (Родительский процесс / Координатор проверки)
    // ==========================================================================
    int RunAliceProcess() {
        DWORD pid = GetCurrentProcessId();
        std::string pipe_name = "\\\\.\\pipe\\mai_cb_2026_dh_" + std::to_string(pid);

        std::cout << "[Alice | PID=" << pid << "] Creating named pipe: " << pipe_name << "\n";
        HANDLE pipe = CreateNamedPipeA(
            pipe_name.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            8192,
            8192,
            0,
            nullptr
        );

        if (pipe == INVALID_HANDLE_VALUE) {
            std::cerr << "[Alice | PID=" << pid << "] CreateNamedPipeA failed: " << GetLastError() << "\n";
            return 1;
        }

        // Получаем путь к текущему exe, чтобы запустить второй процесс
        char exe_path[MAX_PATH]{};
        if (GetModuleFileNameA(nullptr, exe_path, MAX_PATH) == 0) {
            std::cerr << "[Alice | PID=" << pid << "] GetModuleFileNameA failed.\n";
            CloseHandle(pipe);
            return 1;
        }

        std::string cmd_line = "\"" + std::string(exe_path) + "\" --bob " + pipe_name;
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};

        if (!CreateProcessA(
                nullptr,
                cmd_line.data(),
                nullptr,
                nullptr,
                FALSE,
                0,
                nullptr,
                nullptr,
                &si,
                &pi
            )) {
            std::cerr << "[Alice | PID=" << pid << "] CreateProcessA failed: " << GetLastError() << "\n";
            CloseHandle(pipe);
            return 1;
        }

        bool verification_passed = false;

        try {
            BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
            if (!connected) {
                throw std::runtime_error("ConnectNamedPipe failed: " + std::to_string(GetLastError()));
            }

            std::cout << "[Alice | PID=" << pid << "] Generating DH parameters (" << kDHBitLength << " bits)...\n";
            DiffieHellmanService dh(PrimalityTestType::MillerRabin, kPrimalityProb, kDHBitLength);
            TruncationKDF kdf;

            DHParameters params = dh.GetParameterGenerator().GenerateParameters();
            DHKeyPair alice_keys = dh.GenerateKeyPair(params);

            // 1. Отправляем p, g и публичный ключ Алисы A процессу Боба
            SendBigInt(pipe, params.p);
            SendBigInt(pipe, params.g);
            SendBigInt(pipe, alice_keys.public_key);

            // 2. Получаем публичный ключ Боба B
            BigInt bob_public = ReceiveBigInt(pipe);

            // 3. Вычисляем общий секрет и ключи на стороне Алисы
            BigInt alice_shared = dh.ComputeSharedSecret(params, alice_keys.private_key, bob_public);
            DerivedSymmetricKeys alice_keys_derived = DeriveAllKeys(alice_shared, kdf);

            std::cout << "[Alice | PID=" << pid << "] Shared secret computed.\n"
                      << "  DES (64-bit)       : " << BytesToHex(alice_keys_derived.des_64) << "\n"
                      << "  Rijndael (128-bit) : " << BytesToHex(alice_keys_derived.rijndael_128) << "\n"
                      << "  Rijndael (192-bit) : " << BytesToHex(alice_keys_derived.rijndael_192) << "\n"
                      << "  Rijndael (256-bit) : " << BytesToHex(alice_keys_derived.rijndael_256) << "\n";

            // 4. Получаем от Боба его выработанные ключи для проверки требований задания
            auto bob_des_64 = ReceiveBytes(pipe);
            auto bob_rijndael_128 = ReceiveBytes(pipe);
            auto bob_rijndael_192 = ReceiveBytes(pipe);
            auto bob_rijndael_256 = ReceiveBytes(pipe);

            bool des_ok = (alice_keys_derived.des_64 == bob_des_64) && (alice_keys_derived.des_64.size() == 8);
            bool r128_ok = (alice_keys_derived.rijndael_128 == bob_rijndael_128) && (alice_keys_derived.rijndael_128.size() == 16);
            bool r192_ok = (alice_keys_derived.rijndael_192 == bob_rijndael_192) && (alice_keys_derived.rijndael_192.size() == 24);
            bool r256_ok = (alice_keys_derived.rijndael_256 == bob_rijndael_256) && (alice_keys_derived.rijndael_256.size() == 32);

            verification_passed = des_ok && r128_ok && r192_ok && r256_ok;

            std::cout << "\n=== VERIFICATION SUMMARY ===\n"
                      << "  DES 64-bit match       : " << (des_ok ? "PASS" : "FAIL") << "\n"
                      << "  Rijndael 128-bit match : " << (r128_ok ? "PASS" : "FAIL") << "\n"
                      << "  Rijndael 192-bit match : " << (r192_ok ? "PASS" : "FAIL") << "\n"
                      << "  Rijndael 256-bit match : " << (r256_ok ? "PASS" : "FAIL") << "\n";
        } catch (const std::exception &ex) {
            std::cerr << "[Alice | PID=" << pid << "] Error: " << ex.what() << "\n";
        }

        // Ждем завершения дочернего процесса и освобождаем ресурсы Windows
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD child_exit_code = 1;
        GetExitCodeProcess(pi.hProcess, &child_exit_code);

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);

        if (!verification_passed || child_exit_code != 0) {
            std::cerr << "[RESULT] Inter-process Diffie-Hellman key exchange FAILED.\n";
            return 1;
        }

        std::cout << "[RESULT] Inter-process Diffie-Hellman key exchange PASSED.\n";
        return 0;
    }

} // namespace

int main(int argc, char *argv[]) {
    if (argc == 3 && std::string(argv[1]) == "--bob") {
        return RunBobProcess(argv[2]);
    }
    return RunAliceProcess();
}
