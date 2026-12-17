#pragma once

// Мост между прежним (v4) и актуальным (v5) хэшем AllPass.
//
// v5 — текущий движок с исправленной упаковкой фолда (полный ранг 128 бит);
// v4 оставлен отдельной копией (lfsr_v4.h / lfsr_hash_v4.h), чтобы читать
// и конвертировать хранилища v4.* бит-в-бит. Легаси v3 удалено.
// Здесь собраны только те адаптеры, которые нужны общему коду приложения.

#include "lfsr_hash.h"
#include "lfsr_hash_v4.h"

#include <cstdint>
#include <limits>
#include <span>

/// Режим хэширования, с которым открыто/создаётся хранилище.
enum class HashMode {
    V4, // v4.*: прежний движок (у фолда ранг 120 бит)
    V5  // v5.*: текущий движок, полный 128-битный выход фолда
};

namespace lfsr_hash {
/**
     * @brief Привести показатель соли к инъективному виду.
     * @details `pin_to_salt`/`get_salt`/`hash_to_salt` кладут в `q`
     * произвольное число. В v4/v5 `add_salt` не нормализует показатель, поэтому
     * `gcd(q, порядок группы) > 1` склеил бы состояния. Поднимаем q до
     * ближайшего значения, взаимно простого со всеми четырьмя порядками.
     */
inline salt normalize_salt(salt s)
{
    std::int64_t q = s.q;
    if (q <= 0)
        q = 1;

    constexpr std::int64_t q_max = std::numeric_limits<int>::max();
    while (q <= q_max && !salt_is_injective(static_cast<int>(q)))
        ++q;
    if (q > q_max)
        q = 1; // практически недостижимо: рядом всегда есть подходящее q

    s.q = static_cast<int>(q);
    return s;
}

/**
     * @brief Хэшировать очередной кусок, сохраняя состояние между вызовами.
     * @details Старый API AllPass (`hash128(gens&, span)`) использовал `gens`
     * как накопитель: каждый вызов продолжал цепочку. В v4/v5 состояние живёт
     * внутри `hasher`, поэтому копируем его туда и возвращаем обратно после
     * `finish()`. Это сохраняет структуру вызовов без изменения формата.
     */
inline u128 hash128(gens &g, std::span<const std::byte> data)
{
    hasher h;
    h.set_state(g);
    h.update(data);
    u128 result = h.finish();
    g = h.state();
    return result;
}
} // namespace lfsr_hash

namespace lfsr_hash_v4 {
/// Та же нормализация показателя соли, что и в v5.
inline salt normalize_salt(salt s)
{
    std::int64_t q = s.q;
    if (q <= 0)
        q = 1;

    constexpr std::int64_t q_max = std::numeric_limits<int>::max();
    while (q <= q_max && !salt_is_injective(static_cast<int>(q)))
        ++q;
    if (q > q_max)
        q = 1;

    s.q = static_cast<int>(q);
    return s;
}

/// Адаптер старого API `hash128(gens&, span)` для движка v4.
inline u128 hash128(gens &g, std::span<const std::byte> data)
{
    hasher h;
    h.set_state(g);
    h.update(data);
    u128 result = h.finish();
    g = h.state();
    return result;
}
} // namespace lfsr_hash_v4
