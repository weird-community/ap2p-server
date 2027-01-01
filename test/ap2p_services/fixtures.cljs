(ns ap2p-services.fixtures
  "Shared test helpers: fake WebSocket connections, registries installed
  from JSON text, a settable clock, decoded frames and async test
  plumbing."
  (:require [cljs.test :refer [is]]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]))

(def ^:private ids (atom 0))

(defn fake-conn
  "A connection map recording sent frames (:sent atom) and closes
   (:closed atom; :graceful when closed after flush)."
  []
  (let [sent (atom []) closed (atom nil)]
    {:id (swap! ids inc)
     :send! (fn [t] (when-not @closed (swap! sent conj t)))
     :close! (fn [] (reset! closed :abrupt))
     :close-after-flush! (fn [] (reset! closed :graceful))
     :ping! (fn [] nil)
     :sent sent
     :closed closed}))

(defn frames
  "The frames CONN sent, decoded."
  [conn]
  (mapv b/json-parse @(:sent conn)))

(defn last-frame "The last frame CONN sent, decoded." [conn] (some-> (peek @(:sent conn)) b/json-parse))

(defn clear! "Forgets CONN's sent frames." [conn] (reset! (:sent conn) []))

(defn clock
  "A settable clock: {:now (fn [] ms) :advance! (fn [ms])}."
  ([] (clock 1700000000000))
  ([start]
   (let [t (atom start)]
     {:now (fn [] @t) :advance! (fn [ms] (swap! t + ms)) :set! (fn [ms] (reset! t ms))})))

(defn registry-of
  "A registry serving the config PARSE makes of the data DOC (rendered to
   JSON first)."
  [parse doc]
  (let [reg (c/registry {:path "/nonexistent" :parse parse :empty nil :log (fn [& _])})]
    (c/install! reg (parse (.stringify js/JSON (clj->js doc))))
    reg))

(defn json [v] (.stringify js/JSON (clj->js v)))

(defn done-after
  "Runs the promise P, then calls DONE; a rejection fails the test."
  [p done]
  (-> p
      (p/catch (fn [e] (is (nil? e) (str "unexpected rejection: " (ex-message e) " " (pr-str (ex-data e))))))
      (p/finally (fn [] (done)))))

(defn sleep [ms] (p/delay ms))

(defn wait-for
  "Resolves once (PRED) is truthy, polling every 10 ms, rejecting after
   TIMEOUT-MS (default 3000)."
  ([pred] (wait-for pred 3000))
  ([pred timeout-ms]
   (let [deadline (+ (js/Date.now) timeout-ms)]
     (p/loop []
       (cond (pred) true
             (> (js/Date.now) deadline) (throw (ex-info "timed out waiting" {}))
             :else (p/do (p/delay 10) (p/recur)))))))

(defn tmp-dir [prefix] (b/tmp-dir prefix))
