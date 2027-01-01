(ns ap2p-services.pin-main
  "The entry point of the app-scoped pinning sidekick.

  | flag      | default                                             |
  |-----------|-----------------------------------------------------|
  | `-config` | /var/lib/ap2p/pins/config/pin-apps.json             |
  | `-data`   | /var/lib/ap2p/pins/data (one directory per app)     |
  | `-listen` | 127.0.0.1:9024 (127.0.0.1:$AP2P_PIN_PORT when set)  |

  The config is hot-reloaded on mtime or size change; every reload drops
  the data of apps no longer in it."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.pin-config :as pc]
            [ap2p-services.pin-server :as server]))

(def version "The program version." "0.1.0")

(defn default-listen
  "The default listen address under the environment ENV."
  [env]
  (let [port (str/trim (str (get env "AP2P_PIN_PORT")))]
    (str "127.0.0.1:" (if (str/blank? port) "9024" port))))

(defn main
  "Starts the pinning sidekick from the command line and the environment."
  [& _]
  (try
    (let [flags (c/parse-flags {"config" "/var/lib/ap2p/pins/config/pin-apps.json"
                                "data" "/var/lib/ap2p/pins/data"
                                "listen" (default-listen (b/env))}
                               (b/argv))
          [host port] (c/split-host-port (get flags "listen"))
          data (b/mkdirs! (get flags "data") 0700)
          m-ref (atom nil)
          reg (c/registry {:path (get flags "config") :parse pc/parse :empty pc/empty-config
                           :on-install (fn [cfg] (when-let [m @m-ref] (server/apply-config! m cfg)))})
          m (server/make-manager data reg)]
      (reset! m-ref m)
      (c/start-registry! reg)
      (-> (p/let [{:keys [port stop!]} (server/start! m version host port)]
            (b/log! "ap2p-pin" version "listening on" (str host ":" port) "(config:" (get flags "config") "data:" (str data ")"))
            (b/on-signals! (fn [sig] (b/log! "received" sig "- shutting down") (p/finally (stop!) #(b/exit! 0)))))
          (p/catch (fn [e] (b/log! "ap2p-pin failed to start:" (ex-message e)) (b/exit! 1)))))
    (catch :default e
      (b/log! "ap2p-pin:" (ex-message e))
      (b/exit! 2))))
