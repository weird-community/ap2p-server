(ns ap2p-services.relay-manager
  "The relay's per-app state: one always-bound front door per app and a
  lazily started libp2p host, stopped after the node's idle threshold with
  no connections and restarted on the next connection. A config reload is
  applied as a diff: a removed app loses its host and front door, an added
  app gets a front door (its host stays lazy), a hostname or origin change
  is applied live, and a seed, port or limits change restarts only that
  app's host (rebinding the front door when the port moved; every moved
  port is released before any is rebound, so two apps may swap ports). A
  front door whose bind fails is retried every minute. The node-wide cap
  on running hosts answers 503 at the front door when reached."
  (:require [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.json-raw :as raw]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.relay-front :as front]))

(defn make-manager
  "An empty manager. OPTS :start-host (fn [app-fn] -> promise of a host
   map, default the libp2p host), :connect (fn [port] -> promise of a
   socket map), :now-ms, :log, :total-memory, :bind-ports? (default true;
   false when a single-port front router dispatches upgrades)."
  [{:keys [start-host connect now-ms log total-memory bind-ports?] :or {bind-ports? true}}]
  {:apps (atom {})
   :node (atom {})
   :index (atom (c/host-index {}))
   :active (atom 0)
   :bind-ports? (boolean bind-ports?)
   :start-host start-host
   :connect (or connect (fn [port] (b/tcp-connect! "127.0.0.1" port 5000)))
   :now (or now-ms b/now-ms)
   :log (or log b/log!)
   :total-memory (or total-memory (b/total-memory))
   :queue (atom (p/resolved nil))})

(defn entry-by-host
  "The relay entry atom serving the raw Host header HOST, or nil."
  [m host]
  (:entry (c/app-by-host @(:index m) host)))

(defn- rebuild-index! [m]
  (reset! (:index m)
          (c/host-index (into {} (map (fn [[id e]] [id {:hosts (get-in @e [:cfg :hosts]) :entry e}]) @(:apps m))))))

(defn- over-cap-error []
  (ex-info "active host cap reached" {:ap2p-services/over-cap true}))

(defn- stop-host! [m e]
  (p/let [starting (:starting @e)
          _ (when starting (p/catch starting (fn [_] nil)))]
    (when-let [h (:host @e)]
      (swap! e assoc :host nil)
      (swap! (:active m) dec)
      ((:stop! h)))))

(defn dial-host!
  "Ensures the host of entry E runs (under the active-host cap) and
   connects to its loopback WebSocket port. Resolves to the upstream
   socket map."
  [m e]
  (let [connect (fn [h] (swap! e assoc :last-active ((:now m))) ((:connect m) (:ws-port h)))]
    (cond
      (:host @e) (connect (:host @e))
      (:starting @e) (p/let [h (:starting @e)] (connect h))
      :else
      (let [cap (rc/max-active-hosts @(:node m) (:total-memory m))]
        (if (> (swap! (:active m) inc) cap)
          (do (swap! (:active m) dec) (p/rejected (over-cap-error)))
          (let [started (-> ((:start-host m) (fn [] (:cfg @e)))
                            (p/then (fn [h]
                                      (swap! e assoc :host h :starting nil)
                                      ((:log m) "app" (:id @e) "host started (peer" (:peer-id h) "ws port" (str (:ws-port h) ")"))
                                      h))
                            (p/catch (fn [err]
                                       (swap! (:active m) dec)
                                       (swap! e assoc :starting nil)
                                       (throw err))))]
            (swap! e assoc :starting started)
            (p/let [h started] (connect h))))))))

(defn- try-bind! [m e]
  (if-not (:bind-ports? m)
    (p/resolved nil)
    (let [port (get-in @e [:cfg :port])
          fd (front/make-front {:cfg-fn (fn [] (:cfg @e))
                                :dial (fn [] (dial-host! m e))
                                :track (fn [delta] (swap! e (fn [x] (-> x (update :conns + delta) (assoc :last-active ((:now m)))))))
                                :now-ms (:now m)
                                :log (:log m)})]
      (-> (front/bind! fd port)
          (p/then (fn [bound] (swap! e assoc :front bound) bound))
          (p/catch (fn [err] ((:log m) "app" (:id @e) "front door bind on port" port "failed (will retry):" (ex-message err)) nil))))))

(defn apply-config!
  "Applies the parsed relay CONFIG to M (see the namespace doc). Resolves
   when every bind has been attempted."
  [m config]
  (reset! (:node m) (:node config))
  (let [apps (:apps config)
        current @(:apps m)]
    (p/do
      ;; removed apps
      (p/all (for [[id e] current :when (not (contains? apps id))]
               (do ((:log m) "app" id "removed - closing")
                   (swap! (:apps m) dissoc id)
                   (p/all [(when-let [f (:front @e)] ((:close! f))) (stop-host! m e)]))))
      ;; release every moved port before any rebind
      (p/all (for [[id next] apps
                   :let [e (get current id)]
                   :when (and (:bind-ports? m) e (:front @e) (not= (get-in @e [:cfg :port]) (:port next)))]
               (let [f (:front @e)] (swap! e assoc :front nil) ((:close! f)))))
      (p/all (for [[id next] apps]
               (let [e (get current id)]
                 (if (nil? e)
                   (let [e (atom {:id id :cfg next :peer-id (rc/peer-id-from-seed (:seed next)) :conns 0 :last-active ((:now m))})]
                     ((:log m) "app" id (if (:bind-ports? m) (str "added (port " (:port next) ")") "added"))
                     (swap! (:apps m) assoc id e)
                     (try-bind! m e))
                   (let [prev (:cfg @e)
                         restart? (or (not= (:seed prev) (:seed next))
                                      (and (:bind-ports? m) (not= (:port prev) (:port next)))
                                      (not= (:limits prev) (:limits next)))]
                     (p/do
                       (when restart?
                         ((:log m) "app" id "seed/port/limits changed - restarting host")
                         (swap! e assoc :peer-id (rc/peer-id-from-seed (:seed next)))
                         (stop-host! m e))
                       (swap! e assoc :cfg next)
                       (when (and (:bind-ports? m) (not (:front @e))) (try-bind! m e))))))))
      (rebuild-index! m))))

(defn enqueue-apply!
  "Queues `apply-config!` of CONFIG behind any apply still running (reloads
   apply in order). Returns the promise of this apply."
  [m config]
  (let [next (-> @(:queue m)
                 (p/catch (fn [_] nil))
                 (p/then (fn [_] (apply-config! m config)))
                 (p/catch (fn [e] ((:log m) "relay config apply failed:" (ex-message e)) nil)))]
    (reset! (:queue m) next)
    next))

(defn rebind-once!
  "Retries the front doors whose bind failed."
  [m]
  (if-not (:bind-ports? m)
    (p/resolved [])
    (p/all (for [[_ e] @(:apps m) :when (nil? (:front @e))] (try-bind! m e)))))

(defn reap-once!
  "Stops the hosts with no connections idle past the node's threshold at
   NOW-MS."
  [m now-ms]
  (let [idle (rc/idle-stop-ms @(:node m))]
    (p/all (for [[id e] @(:apps m)
                 :when (and (:host @e) (zero? (:conns @e)) (>= (- now-ms (:last-active @e)) idle))]
             (do ((:log m) "app" id "idle - stopping host") (stop-host! m e))))))

(defn close-all!
  "Closes every front door and host."
  [m]
  (reset! (:index m) (c/host-index {}))
  (p/all (for [[id e] @(:apps m)]
           (do (swap! (:apps m) dissoc id)
               (p/all [(when-let [f (:front @e)] ((:close! f))) (stop-host! m e)])))))

(defn snapshot
  "{:apps n :hosts-running n :conns n :reservations n :per-app {id
   {:peer-id :running :conns}}}."
  [m]
  (let [entries @(:apps m)
        per-app (into {} (map (fn [[id e]] [id {:peer-id (or (:peer-id @e) "") :running (some? (:host @e)) :conns (:conns @e)}])) entries)]
    {:apps (count entries)
     :hosts-running (count (filter :running (vals per-app)))
     :conns (reduce + 0 (map :conns (vals per-app)))
     :reservations (reduce + 0 (keep (fn [[_ e]] (when-let [h (:host @e)] ((:reservations h)))) entries))
     :per-app per-app}))

(defn health-response
  "The /healthz response of M with VERSION for the request map REQ (GET
   only)."
  [m version req]
  (cond
    (not= "/healthz" (:path req)) {:status 404 :headers {"Content-Type" "text/plain; charset=utf-8" "X-Content-Type-Options" "nosniff"} :body "404 page not found\n"}
    (not (contains? #{"GET" "HEAD"} (:method req))) {:status 405 :headers {"Allow" "GET, HEAD" "Content-Type" "text/plain; charset=utf-8" "X-Content-Type-Options" "nosniff"} :body "Method Not Allowed\n"}
    :else
    (let [{:keys [apps hosts-running conns reservations per-app]} (snapshot m)
          q raw/quote-string
          per (raw/render-object (map (fn [[id {:keys [peer-id running conns]}]]
                                        [id (raw/render-object [["peer_id" (q peer-id)] ["running" (str running)] ["conns" (str conns)]])])
                                      (sort-by key per-app)))]
      {:status 200 :headers {"Content-Type" "application/json"}
       :body (str (b/go-escape (raw/render-object [["apps" (str apps)] ["circuits" "0"] ["conns" (str conns)]
                                                   ["hosts_running" (str hosts-running)] ["ok" "true"] ["per_app" per]
                                                   ["reservations" (str reservations)] ["version" (q version)]]))
                  "\n")})))

(defn start-timers!
  "The minute bind-retry and idle-reap loop. Returns its stop function."
  [m]
  (b/every! 60000 (fn [] (p/do (rebind-once! m) (reap-once! m ((:now m)))))))
