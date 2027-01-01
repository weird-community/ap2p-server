(ns ap2p-services.relay-main
  "The entry point of the relay.

  | flag      | default                                                  |
  |-----------|----------------------------------------------------------|
  | `-apps`   | /var/lib/ap2p/relay/relay-apps.json                      |
  | `-health` | 127.0.0.1:9022 (127.0.0.1:$AP2P_RELAY_HEALTH_PORT when set) |

  The apps file is hot-reloaded on mtime or size change and applied as a
  diff; `/healthz` on the health address is what the node agent probes."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.libp2p :as libp2p]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.relay-manager :as manager]))

(def version "The program version." "0.1.0")

(defn default-health
  "The default health address under the environment ENV."
  [env]
  (let [port (str/trim (str (get env "AP2P_RELAY_HEALTH_PORT")))]
    (str "127.0.0.1:" (if (str/blank? port) "9022" port))))

(defn main
  "Starts the relay from the command line and the environment."
  [& _]
  (try
    (let [flags (c/parse-flags {"apps" "/var/lib/ap2p/relay/relay-apps.json" "health" (default-health (b/env))} (b/argv))
          [host port] (c/split-host-port (get flags "health"))
          m (manager/make-manager {:start-host libp2p/start-host!})
          reg (c/registry {:path (get flags "apps") :parse rc/parse :empty rc/empty-config
                           :on-install (fn [cfg] (manager/enqueue-apply! m cfg))})
          _ (c/start-registry! reg)
          stop-timers (manager/start-timers! m)
          server (b/http-server (fn [raw-req res] (b/respond! res (manager/health-response m version (b/request-map raw-req)))) nil)]
      (-> (p/let [bound (b/listen! server host port)]
            (b/log! "ap2p-relay" version "listening (health:" (str host ":" bound) "apps:" (str (get flags "apps") ")"))
            (b/on-signals! (fn [sig]
                             (b/log! "received" sig "- shutting down")
                             (stop-timers)
                             (p/finally (p/all [(b/close-server! server) (manager/close-all! m)]) #(b/exit! 0)))))
          (p/catch (fn [e] (b/log! "ap2p-relay failed to start:" (ex-message e)) (b/exit! 1)))))
    (catch :default e
      (b/log! "ap2p-relay:" (ex-message e))
      (b/exit! 2))))
