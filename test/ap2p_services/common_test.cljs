(ns ap2p-services.common-test
  "Origins, hosts, decoding, limiters, flags and the hot-reloaded registry."
  (:require [cljs.test :refer [deftest is testing]]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.fixtures :as fx]
            [ap2p-services.json-raw :as raw]
            [ap2p-services.signal-apps :as apps]))

(deftest origin-allowlist-matches-exact-wildcard-and-any
  (doseq [[origins origin want] [[[] "https://evil.example" true]
                                 [nil "" true]
                                 [["*"] "https://anything" true]
                                 [["https://chat.example.com"] "https://chat.example.com" true]
                                 [["https://chat.example.com"] "http://chat.example.com" false]
                                 [["https://chat.example.com"] "" false]
                                 [["*.example.com"] "https://a.example.com" true]
                                 [["*.example.com"] "http://a.b.example.com:8080" true]
                                 [["*.example.com"] "https://example.com" false]
                                 [["*.example.com" "https://example.com"] "https://example.com" true]
                                 [["*.example.com"] "https://badexample.com" false]
                                 [["*.example.com"] "https://example.com.evil" false]
                                 [["*.example.com"] "" false]]]
    (is (= want (c/origin-allowed? origins origin)) (pr-str origins origin))))

(deftest host-index-exact-wins-over-wildcards
  (let [apps {"a" {:id "a" :hosts ["Chat.Example.COM" " "]} "b" {:id "b" :hosts ["*.example.com"]}}
        idx (c/host-index apps)]
    (is (= "a" (:id (c/app-by-host idx "chat.example.com"))))
    (is (= "a" (:id (c/app-by-host idx "CHAT.example.com:443"))) "port stripped, case folded")
    (is (= "a" (:id (c/app-by-host idx "chat.example.com."))) "trailing dot dropped")
    (is (= "b" (:id (c/app-by-host idx "other.example.com"))))
    (is (nil? (c/app-by-host idx "example.com")) "the wildcard base itself is not covered")
    (is (nil? (c/app-by-host idx "nope.ro")))
    (is (= "example.com" (c/host-only "example.com:8443")))
    (is (= "[::1]" (c/host-only "[::1]:80")))))

(deftest strict-decoding-refuses-mistyped-fields
  (is (= 0 (c/dec-int nil [:x])))
  (is (= 5 (c/dec-int 5 [:x])))
  (doseq [bad [1.5 "5" true []]]
    (is (= :ap2p-services/config-error (:type (ex-data (try (c/dec-int bad [:x]) (catch :default e e))))) (pr-str bad)))
  (is (= "" (c/dec-str nil [:x])))
  (is (= ["a" ""] (c/dec-strs ["a" nil] [:x])))
  (is (thrown? js/Error (c/dec-strs "a" [:x])))
  (is (thrown? js/Error (c/decode-file "{nope")))
  (is (thrown? js/Error (c/decode-file "[]")))
  (is (= {} (c/decode-file "null"))))

(deftest token-bucket-bursts-then-refills
  (let [{:keys [now advance!]} (fx/clock)
        bk (c/bucket 10 3 now)]
    (is (every? true? (repeatedly 3 #(c/take! bk))))
    (is (false? (c/take! bk)) "burst spent")
    (advance! 100)
    (is (true? (c/take! bk)) "one token per 100 ms at 10/s")
    (is (false? (c/take! bk)))
    (advance! 10000)
    (is (true? (c/take! bk 3)))
    (is (false? (c/take! bk 1)) "never above the burst")))

(deftest reserve-reports-the-wait-for-the-debt
  (let [{:keys [now advance!]} (fx/clock)
        bk (c/bucket 1000 1000 now)]
    (is (= 0 (c/reserve! bk 1000)))
    (is (= 500 (c/reserve! bk 500)) "500 bytes of debt at 1000/s is half a second")
    (advance! 500)
    (is (= 0 (c/reserve! bk 0)))))

(deftest window-limiter-slides-and-takes-per-call-budgets
  (let [{:keys [now advance!]} (fx/clock)
        l (c/window-limiter 2 60000 now)]
    (is (c/allow! l "ip"))
    (is (c/allow! l "ip"))
    (is (not (c/allow! l "ip")))
    (is (c/allow! l "other") "keys are independent")
    (is (c/allow! l "ip" 3) "a per-call budget overrides the default")
    (advance! 60001)
    (is (c/allow! l "ip") "the window slid")
    (c/sweep! l)
    (advance! 120000)
    (c/sweep! l)
    (is (empty? @(:hits l)))))

(deftest flags-parse-go-style
  (is (= {"listen" "127.0.0.1:1" "apps" "x"} (c/parse-flags {"listen" "a" "apps" "x"} ["-listen" "127.0.0.1:1"])))
  (is (= {"listen" "b" "apps" "y"} (c/parse-flags {"listen" "a" "apps" "x"} ["--listen=b" "-apps=y"])))
  (is (thrown? js/Error (c/parse-flags {"listen" "a"} ["-nope" "1"])))
  (is (thrown? js/Error (c/parse-flags {"listen" "a"} ["-listen"])))
  (is (= ["127.0.0.1" 9020] (c/split-host-port "127.0.0.1:9020")))
  (is (= ["127.0.0.1" 80] (c/split-host-port ":80"))))

(deftest registry-reloads-on-change-and-keeps-the-last-good-config
  (let [dir (fx/tmp-dir "ap2p-reg-")
        path (b/path-join dir "signal-apps.json")
        logs (atom [])
        installed (atom 0)
        reg (c/registry {:path path :parse apps/parse :empty apps/empty-config
                         :on-install (fn [_] (swap! installed inc)) :log (fn [& a] (swap! logs conj a))})]
    (testing "missing file: nothing served"
      (is (thrown? js/Error (c/load! reg)))
      (is (nil? (c/poll! reg))))
    (b/write-text! path (fx/json {"apps" {"a" {"hosts" ["a.example.com"]}}}))
    (is (= :reloaded (c/poll! reg)))
    (is (= "a" (:id (c/app-by-host (:index (c/current reg)) "a.example.com"))))
    (is (nil? (c/poll! reg)) "unchanged file: no reload")
    (b/write-text! path "{\"apps\": {\"a\": {\"hosts\": 5}}}")
    (is (= :failed (c/poll! reg)))
    (is (= "a" (:id (c/app-by-host (:index (c/current reg)) "a.example.com"))) "the last good config stays")
    (is (nil? (c/poll! reg)) "a broken file is not re-parsed every tick")
    (b/write-text! path (fx/json {"apps" {"b" {"hosts" ["b.example.com"]}}}))
    (is (= :reloaded (c/poll! reg)))
    (is (nil? (c/app-by-host (:index (c/current reg)) "a.example.com")))
    (is (= 2 @installed))))

(deftest raw-json-keeps-values-verbatim
  (let [text "{ \"t\" : \"signal\", \"payload\" : { \"n\" : 12345678901234567890 , \"s\" : \"a b\\\"c\" , \"a\": [1, {\"x\": null}] }, \"t\": \"last\" }"
        fields (raw/object-fields text)]
    (is (= "{\"n\":12345678901234567890,\"s\":\"a b\\\"c\",\"a\":[1,{\"x\":null}]}" (raw/field fields "payload")))
    (is (= "\"last\"" (raw/field fields "t")) "the last duplicate wins")
    (is (nil? (raw/object-fields "[1,2]")))
    (is (= ["1" "{\"a\":2}" "\"x y\""] (raw/array-elements "[ 1 , {\"a\" : 2}, \"x y\" ]")))
    (is (= "{\"a\":1,\"c\":true}" (raw/render-object [["a" "1"] ["b" nil] ["c" "true"]])))
    (is (= "\"\\u003cb\\u003e\"" (b/go-escape (raw/quote-string "<b>"))))))

(deftest address-keys-group-ipv6-by-its-64
  (is (= "2001:db8:1:2::/64" (c/address-key "2001:db8:1:2:aaaa::1")))
  (is (= "2001:db8:1:2::/64" (c/address-key "2001:0DB8:0001:0002::5")))
  (is (= "0:0:0:0::/64" (c/address-key "::1")))
  (is (= "fe80:0:0:0::/64" (c/address-key "fe80::1%eth0")))
  (is (= "2001:db8:0:0::/64" (c/address-key "2001:db8::192.0.2.1")))
  (is (= "192.0.2.1" (c/address-key "::ffff:192.0.2.1")) "an IPv4-mapped address is its IPv4 address")
  (is (= "192.0.2.1" (c/address-key "192.0.2.1")))
  (is (= "not:an::ip::x" (c/address-key "not:an::ip::x")) "anything else as it is"))

(deftest bucket-refund-and-rate-change
  (let [t (atom 0) bk (c/bucket 10 10 #(deref t))]
    (c/take! bk 4)
    (c/refund! bk 2)
    (is (= 8 (:tokens @bk)))
    (c/refund! bk 5)
    (is (= 10 (:tokens @bk)) "never above the burst")
    (c/set-rate! bk 4 4)
    (is (= [4 4 4] ((juxt :tokens :rate :burst) @bk)))))
