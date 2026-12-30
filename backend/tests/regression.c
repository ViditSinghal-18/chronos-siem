/* Compile with all backend modules except server, main and siem_engine.
   Include the engine here to drive its internal clock-dependent operations. */
#include "../src/siem_engine.c"
#include <assert.h>

int main(void) {
    SegTree st;
    segtree_init(&st, 1000);
    for (int t = 0; t < 165; ++t) {
        segtree_record(&st, 1000+t, t%2, t%101);
        for (int a = 0; a < 60; a++) {
            int count = 0, max = 0, anomalies = 0;
            for (int b = a; b < 60; ++b) {
                int second = t-59+b;
                if (second >= 0) {
                    count++;
                    anomalies += second%2;
                    if (second%101 > max) max = second%101;
                }
                SegQueryResult q = segtree_query(&st,a,b);
                assert(q.total_events == count && q.max_risk == max && q.anomaly_events == anomalies);
            }
        }
    }
    segtree_advance_to(&st, 1224);
    assert(segtree_query(&st,0,59).total_events == 0);

    MaxHeap h;
    assert(heap_init(&h,131));
    int scores[131] = {0};
    for (int i = 0; i < 3000; i++) {
        HeapEntry v = {0};
        v.slot_id = i%131;
        v.risk_score = scores[v.slot_id] = (i*37)%101;
        heap_upsert(&h,&v);
        HeapEntry sorted[131];
        size_t n = heap_top_k(&h,sorted,131);
        assert(n == (i < 131 ? (size_t)i+1 : 131));
        for (size_t j = 0; j < n; j++) {
            assert(h.positions[h.nodes[j].slot_id] == j+1);
            assert(sorted[j].risk_score == scores[sorted[j].slot_id]);
            if (j) assert(sorted[j-1].risk_score >= sorted[j].risk_score);
        }
    }
    heap_free(&h);

    SiemEngine e;
    assert(siem_init(&e));
    uint64_t hits = e.sig_trie.total_hits;
    clear_failures(&e);
    IPSession *a = ht_find(&e.ip_table,"10.24.8.14");
    IPSession *b = ht_find(&e.ip_table,"10.24.12.77");
    assert(a && b);
    for (int i = 0; i < 200; i++) update_failures(&e,1000,a);
    update_failures(&e,2000,b);
    update_failures(&e,3000,b);
    update_failures(&e,12999,a);
    assert(dq_max(&e.fail_deque) == 201);
    update_failures(&e,13000,NULL);
    assert(dq_max(&e.fail_deque) == 2);
    update_failures(&e,30000,a);
    assert(dq_max(&e.fail_deque) == 1);
    siem_simulate(&e,"ssh_bruteforce",NULL);
    siem_simulate(&e,"botnet_ring",NULL);
    assert(e.attack_graph.cyclic_scc_count > 0);
    siem_simulate(&e,"reset",NULL);
    assert(e.total_events == 6 && e.block_tree.node_count == 3);
    assert(e.sig_trie.total_hits == hits && e.next_event_id == 6);
    uint64_t sensors = 0;
    CLLNode *p = e.sensors.head;
    for (size_t i=0;i<e.sensors.count;i++,p=p->next) sensors += p->events_ingested;
    assert(sensors == 6 && e.total_anomalies > 0);
    segtree_advance_to(&e.seg_tree,e.seg_tree.current_sec+60);
    JsonBuf buf;
    jbuf_init(&buf,4096);
    siem_state_json(&e,&buf);
    assert(strstr(buf.data,"\"total_anomalies\":0,"));
    assert(strstr(buf.data,"\"anomalies_since_reset\":"));
    puts(buf.data);
    jbuf_free(&buf);
    siem_destroy(&e);
    return 0;
}
