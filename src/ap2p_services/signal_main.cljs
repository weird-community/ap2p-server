(ns ap2p-services.signal-main
  "The entry point of the signal server.

  | flag      | default                                    |
  |-----------|--------------------------------------------|
  | `-listen` | 127.0.0.1:9020 (127.0.0.1:$AP2P_SIGNAL_PORT when set) |
  | `-apps`   | /var/lib/ap2p/signal/signal-apps.json      |

  The apps file is hot-reloaded on mtime or size change; until it first
  appears the server answers every app hostname 404."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-server :as server]))

(def version "The program version." "0.1.0")

(defn default-listen
  "The default listen address under the environment ENV."
  [env]
  (let [port (str/trim (str (get env "AP2P_SIGNAL_PORT")))]
    (str "127.0.0.1:" (if (str/blank? port) "9020" port))))

(defn main
  "Starts the signal server from the command line and the environment."
  [& _]
  (try
    (let [flags (c/parse-flags {"listen" (default-listen (b/env)) "apps" "/var/lib/ap2p/signal/signal-apps.json"} (b/argv))
          [host port] (c/split-host-port (get flags "listen"))
          reg (c/start-registry! (c/registry {:path (get flags "apps") :parse apps/parse :empty apps/empty-config}))
          state (server/make-state reg)]
      (-> (p/let [{:keys [port stop!]} (server/start! state host port)]
            (b/log! "ap2p-signal" version "listening on" (str host ":" port) "(apps:" (str (get flags "apps") ")"))
            (b/on-signals! (fn [sig] (b/log! "received" sig "- shutting down") (p/finally (stop!) #(b/exit! 0)))))
          (p/catch (fn [e] (b/log! "ap2p-signal failed to start:" (ex-message e)) (b/exit! 1)))))
    (catch :default e
      (b/log! "ap2p-signal:" (ex-message e))
      (b/exit! 2))))
