(ns ap2p-services.examples-test
  "Checks that the helper examples evaluate cleanly and README.md documents
  the unified ap2p-server flags and environment variables."
  (:require [cljs.test :refer [deftest is]]
            [clojure.string :as str]
            [ap2p-services.binding :as b]
            [ap2p-services.examples :as examples]))

(def readme (b/read-text "README.md"))

(deftest examples-and-readme-basics
  (is (pos? (count examples/shown)))
  (doseq [[source value] examples/shown]
    (is (string? source))
    (is (some? value)))
  (doseq [s ["AP2P_SECRET" "AP2P_HOST" "AP2P_ORIGINS" "AP2P_TURN_REALM" "AP2P_TURN_URLS"
             "AP2P_PINS_ENABLED" "AP2P_PIN_OPEN_MINT" "ap2p.json"
             "PRAGMA secure_delete = ON" "wal_checkpoint(TRUNCATE)"
             "/healthz" "/.well-known/ap2p" "/mailbox/v1/rooms/" "/pin-credentials" "/pins/v1/" "/ws"]]
    (is (str/includes? readme s) s)))
