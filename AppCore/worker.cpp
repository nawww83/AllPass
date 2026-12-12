#include "worker.h"
#include <QtConcurrent/qtconcurrentrun.h>
#include <memory>
#include <utility>
#include <utils.h>

QFuture<std::shared_ptr<lfsr_rng::Generators>> Worker::seed(lfsr_rng::STATE st)
{
    // Состояние мастера кладём в одну кучную ячейку, которой владеют все
    // копии лямбды через shared_ptr. Так QtConcurrent не размножает мастер-ключ
    // по своим внутренним копиям, а после выполнения ячейка затирается.
    auto threadState = std::make_shared<lfsr_rng::STATE>(std::move(st));
    utils::clear_lfsr_rng_state(st); // Сразу зануляем мастер-ключ в главном потоке

    auto f = [threadState]() {
        // Выделяем генератор в куче внутри shared_ptr
        auto g = std::make_shared<lfsr_rng::Generators>();
        g->seed(*threadState);

        // Зануляем состояние в общей кучной ячейке
        utils::clear_lfsr_rng_state(*threadState);
        return g;
    };

    return QtConcurrent::run(f);
}

QFuture<QVector<lfsr8::u64>> Worker::gen_n(std::shared_ptr<lfsr_rng::Generators> g, int n)
{
    // Фоновому потоку передается shared_ptr (копируется только указатель и счетчик ссылок)
    auto f = [g, n]() {
        QVector<lfsr8::u64> v;
        if (n > 0 && g && g->is_succes()) {
            v.reserve(n);
            for (int i = 0; i < n; ++i) {
                v.push_back(g->next_u64());
            }
        }
        return v;
    };

    return QtConcurrent::run(f);
}
