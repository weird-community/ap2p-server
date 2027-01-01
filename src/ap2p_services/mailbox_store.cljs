(ns ap2p-services.mailbox-store
  "One app's mailbox: a SQLite database in the app's own directory
  (`<data dir>/<app id>/mailbox.sqlite`, WAL, synchronous FULL,
  auto_vacuum INCREMENTAL set before WAL, secure_delete ON), holding
  opaque payloads per room.

  - `seq` is `(unix ms << 20) | counter`: monotonic, restart-safe with
    nothing but the stored rows, BigInt here and string on the wire.
  - A payload already held in its room (same SHA-256 prefix) is deduplicated.
  - Eviction: expired rows go first, then per-room oldest rows past the
    room quota, then app-wide oldest rows past the app byte cap.
  - Replay pages are capped at 1 MiB of payload bytes (at least 1 row).
  - Managed directories carry a `.ap2p-mailbox` marker so cleanup never
    deletes unrelated sibling directories.

  Every operation is synchronous under the driver and returns a settled
  promise."
  (:require [promesa.core :as p]
            [sqlite-cljs.core :as sq]
            [sqlite-cljs.query :as q]
            [ap2p-services.binding :as b]
            [ap2p-services.mailbox-config :as mc]))

(def +marker-file+ "Marker file identifying manager-owned mailbox dirs." ".ap2p-mailbox")
(def +record-overhead+ "Accounted bytes of a row besides its room and payload." 46)
(def +seq-counter-bits+ "Low bits of a seq holding the intra-millisecond counter." 20)
(def +seq-counter-mask+ "The counter's mask." (dec (js/Math.pow 2 20)))
(def +max-replay-bytes+ "Maximum total payload bytes returned by one replay page." (* 1024 1024))

(def schema
  "The DDL of a mailbox database."
  ["CREATE TABLE IF NOT EXISTS messages (seq INTEGER PRIMARY KEY, room TEXT NOT NULL, hash BLOB NOT NULL, ts INTEGER NOT NULL, bytes INTEGER NOT NULL, payload BLOB NOT NULL)"
   "CREATE UNIQUE INDEX IF NOT EXISTS messages_room_hash ON messages (room, hash)"
   "CREATE INDEX IF NOT EXISTS messages_room_seq ON messages (room, seq)"
   "CREATE INDEX IF NOT EXISTS messages_ts ON messages (ts)"])

(defn- big [n] (js/BigInt n))
(defn- num [x] (if (number? x) x (js/Number x)))

(defn make-seq
  "The seq of millisecond MS and COUNTER (a BigInt)."
  [ms counter]
  (js* "((BigInt(~{}) << 20n) | BigInt(~{}))" ms counter))

(defn seq-ms "The millisecond part of SEQ." [s] (js/Number (js* "(~{} >> 20n)" s)))
(defn seq-counter "The counter part of SEQ." [s] (js/Number (js* "(~{} & 1048575n)" s)))

(defn managed-dir?
  "True when DIR was created by the mailbox manager (marker or sqlite file present)."
  [dir]
  (boolean (or (b/stat (b/path-join dir +marker-file+))
               (b/stat (b/path-join dir "mailbox.sqlite")))))

(defn room-max-bytes
  "Per-room byte quota derived from LIMITS: equals max-bytes when <= 4 MiB
   so small caps keep single-room ring semantics; otherwise max(4 MiB, max-bytes/16)."
  [limits]
  (let [mb (mc/max-bytes limits)]
    (if (<= mb (* 4 1048576))
      mb
      (max (* 4 1048576) (quot mb 16)))))

(defn open!
  "Opens (creating) the mailbox of directory DIR on the clock NOW-MS.
   Returns the store atom {:db :dir :bytes :last-ms :count}."
  ([dir] (open! dir b/now-ms))
  ([dir now-ms]
   (b/mkdirs! dir 0700)
   (b/write-private-text! (b/path-join dir +marker-file+) "ap2p-mailbox-v1\n")
   (let [path (b/path-join dir "mailbox.sqlite")
         d (sq/db {:path path
                   :journal-mode :wal
                   :synchronous :full
                   :auto-vacuum :incremental
                   :safe-integers? true})]
     @(q/exec! d "PRAGMA secure_delete = ON")
     @(q/exec! d schema)
     (try @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)") (catch :default _ nil))
     (let [total (num (or @(q/query-value! d "SELECT COALESCE(SUM(bytes), 0) AS n FROM messages") 0))
           max-seq @(q/query-value! d "SELECT MAX(seq) AS s FROM messages")
           now (now-ms)
           [last-ms counter] (if (and (some? max-seq) (>= (seq-ms max-seq) now))
                               [(seq-ms max-seq) (seq-counter max-seq)]
                               [now 0])]
       (atom {:db d :dir dir :bytes total :last-ms last-ms :count counter :now now-ms :dirty-deletes? false})))))

(defn close!
  "Closes the store S after truncating its WAL."
  [s]
  (let [d (:db @s)]
    (try
      (sq/clear-cache! d)
      @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)")
      (catch :default _ nil))
    (try (sq/close! d) (catch :default _ nil))))

(defn purge-and-close!
  "Deletes all rows, runs incremental_vacuum and wal_checkpoint(TRUNCATE),
   then closes store S before its directory is removed."
  [s]
  (let [d (:db @s)]
    (try
      @(q/execute! d ["DELETE FROM messages"])
      (sq/clear-cache! d)
      @(q/exec! d "PRAGMA incremental_vacuum")
      @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)")
      (catch :default _ nil))
    (try (sq/close! d) (catch :default _ nil))))

(defn size
  "The accounted bytes of store S."
  [s]
  (:bytes @s))

(defn next-seq!
  "Mints the next seq of store S at millisecond NOW-MS."
  [s now-ms]
  (let [{:keys [last-ms count]} @s
        [ms c] (cond (> now-ms last-ms) [now-ms 0]
                     (< count +seq-counter-mask+) [last-ms (inc count)]
                     :else [(inc last-ms) 0])]
    (swap! s assoc :last-ms ms :count c)
    (make-seq ms c)))

(defn- evict-room-in-tx
  "Evicts oldest rows inside ROOM exceeding room-max-bytes, preserving KEEP-SEQ."
  [s d room limits keep-seq]
  (let [cap (room-max-bytes limits)
        room-total (num (or @(q/query-value! d ["SELECT COALESCE(SUM(bytes), 0) AS n FROM messages WHERE room = ?" room]) 0))]
    (loop [r-total room-total freed 0]
      (if (<= r-total cap)
        (do (when (pos? freed) (swap! s update :bytes - freed))
            freed)
        (let [rows @(q/query-all! d ["SELECT seq, bytes FROM messages WHERE room = ? AND seq <> ? ORDER BY seq LIMIT 256" room keep-seq])]
          (if (empty? rows)
            (do (when (pos? freed) (swap! s update :bytes - freed))
                freed)
            (let [[drop-seqs dropped] (reduce (fn [[seqs n] row]
                                                (if (<= (- r-total n) cap) (reduced [seqs n]) [(conj seqs (:seq row)) (+ n (num (:bytes row)))]))
                                              [[] 0] rows)]
              (when (seq drop-seqs)
                (doseq [victim drop-seqs] @(q/execute! d ["DELETE FROM messages WHERE seq = ?" victim]))
                (swap! s assoc :dirty-deletes? true))
              (if (zero? dropped)
                (do (when (pos? freed) (swap! s update :bytes - freed)) freed)
                (recur (- r-total dropped) (+ freed dropped))))))))))

(defn- evict-in-tx
  "TTL then size eviction inside a transaction on D for LIMITS at NOW-MS,
   KEEP-SEQ never evicted for size. Returns the bytes freed."
  [s d limits now-ms keep-seq]
  (let [cutoff (- now-ms (mc/ttl-ms limits))
        expired (num @(q/query-value! d ["SELECT COALESCE(SUM(bytes), 0) AS n FROM messages WHERE ts < ?" cutoff]))
        _ (when (pos? expired)
            @(q/execute! d ["DELETE FROM messages WHERE ts < ?" cutoff])
            (swap! s assoc :dirty-deletes? true))
        max-bytes (mc/max-bytes limits)]
    (loop [total (- (:bytes @s) expired) freed expired]
      (if (<= total max-bytes)
        (do (swap! s assoc :bytes total) freed)
        (let [rows @(q/query-all! d (if keep-seq
                                      ["SELECT seq, bytes FROM messages WHERE seq <> ? ORDER BY seq LIMIT 256" keep-seq]
                                      ["SELECT seq, bytes FROM messages ORDER BY seq LIMIT 256"]))]
          (if (empty? rows)
            (do (swap! s assoc :bytes total) freed)
            (let [[drop-seqs dropped] (reduce (fn [[seqs n] row]
                                                (if (<= (- total n) max-bytes) (reduced [seqs n]) [(conj seqs (:seq row)) (+ n (num (:bytes row)))]))
                                              [[] 0] rows)]
              (when (seq drop-seqs)
                (doseq [victim drop-seqs] @(q/execute! d ["DELETE FROM messages WHERE seq = ?" victim]))
                (swap! s assoc :dirty-deletes? true))
              (if (zero? dropped)
                (do (swap! s assoc :bytes total) freed)
                (recur (- total dropped) (+ freed dropped))))))))))

(defn append!
  "Stores PAYLOAD (bytes) in ROOM of store S under LIMITS at NOW-MS.
   Resolves to {:seq BigInt :id hex :ts ms :deduped bool}, or
   {:error :too-large}."
  [s room payload limits now-ms]
  (if (> (b/byte-length payload) (mc/max-message-bytes limits))
    (p/resolved {:error :too-large})
    (let [hash (b/slice-bytes (b/sha256 payload) 0 16)
          d (:db @s)
          cutoff (- now-ms (mc/ttl-ms limits))]
      (q/transact! d (fn [tx]
                       (let [existing @(q/query-one! tx ["SELECT seq, ts, bytes FROM messages WHERE room = ? AND hash = ?" room hash])]
                         (if (and existing (>= (num (:ts existing)) cutoff))
                           {:seq (:seq existing) :id (b/hex hash) :ts (num (:ts existing)) :deduped true}
                           (let [_ (when existing
                                     @(q/execute! tx ["DELETE FROM messages WHERE seq = ?" (:seq existing)])
                                     (swap! s (fn [st] (-> st (update :bytes - (num (:bytes existing))) (assoc :dirty-deletes? true)))))
                                 new-seq (next-seq! s now-ms)
                                 bytes (+ +record-overhead+ (b/byte-length room) (b/byte-length payload))]
                             @(q/execute! tx ["INSERT INTO messages (seq, room, hash, ts, bytes, payload) VALUES (?, ?, ?, ?, ?, ?)"
                                              new-seq room hash now-ms bytes (b/->bytes payload)])
                             (swap! s update :bytes + bytes)
                             (evict-room-in-tx s tx room limits new-seq)
                             (evict-in-tx s tx limits now-ms new-seq)
                             {:seq new-seq :id (b/hex hash) :ts now-ms :deduped false}))))))))

(defn sweep!
  "Applies retention and byte caps to store S at NOW-MS, then runs
   incremental_vacuum and wal_checkpoint(TRUNCATE) unconditionally so idle
   apps still truncate stale WAL frames after crashes."
  [s limits now-ms]
  (let [d (:db @s)]
    (p/let [freed (q/transact! d (fn [tx] (evict-in-tx s tx limits now-ms nil)))]
      (sq/clear-cache! d)
      @(q/exec! d "PRAGMA incremental_vacuum")
      @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)")
      (swap! s assoc :dirty-deletes? false)
      freed)))

(defn- count-within-bytes [meta-rows max-bytes]
  (loop [xs (seq meta-rows) cnt 0 total 0]
    (if-not xs
      cnt
      (let [sz (num (:plen (first xs)))]
        (if (and (pos? cnt) (> (+ total sz) max-bytes))
          cnt
          (recur (next xs) (inc cnt) (+ total sz)))))))

(defn- cap-rows-by-bytes [rows max-bytes]
  (loop [xs (seq rows) acc [] total 0]
    (if-not xs
      acc
      (let [row (first xs)
            sz (b/byte-length (:payload row))]
        (if (and (seq acc) (> (+ total sz) max-bytes))
          acc
          (recur (next xs) (conj acc row) (+ total sz)))))))

(defn read-page
  "Up to LIMIT live rows of ROOM in store S (capped at +max-replay-bytes+
   of payload bytes, always returning at least one row when available):
   forward from CURSOR (exclusive) when FORWARD?, else backward from CURSOR
   (exclusive; 0 = from the newest), always in ascending seq order."
  [s room cursor forward? limit cutoff-ms]
  (let [d (:db @s)]
    (p/let [{:keys [lo hi]} (q/query-one! d ["SELECT MIN(seq) AS lo, MAX(seq) AS hi FROM messages WHERE room = ? AND ts >= ?" room cutoff-ms])]
      (if (nil? lo)
        {:records [] :has-more false :oldest-seq (big 0) :latest-seq (big 0)}
        (p/let [meta-rows (q/query-all! d (cond
                                            forward? ["SELECT seq, LENGTH(payload) AS plen FROM messages WHERE room = ? AND ts >= ? AND seq > ? ORDER BY seq LIMIT ?" room cutoff-ms cursor limit]
                                            (pos? (js/Number cursor)) ["SELECT seq, LENGTH(payload) AS plen FROM messages WHERE room = ? AND ts >= ? AND seq < ? ORDER BY seq DESC LIMIT ?" room cutoff-ms cursor limit]
                                            :else ["SELECT seq, LENGTH(payload) AS plen FROM messages WHERE room = ? AND ts >= ? ORDER BY seq DESC LIMIT ?" room cutoff-ms limit]))
                take-n (count-within-bytes meta-rows +max-replay-bytes+)]
          (if (zero? take-n)
            {:records [] :has-more false :oldest-seq lo :latest-seq hi}
            (p/let [rows (q/query-all! d (cond
                                           forward? ["SELECT seq, hash, ts, payload FROM messages WHERE room = ? AND ts >= ? AND seq > ? ORDER BY seq LIMIT ?" room cutoff-ms cursor take-n]
                                           (pos? (js/Number cursor)) ["SELECT seq, hash, ts, payload FROM messages WHERE room = ? AND ts >= ? AND seq < ? ORDER BY seq DESC LIMIT ?" room cutoff-ms cursor take-n]
                                           :else ["SELECT seq, hash, ts, payload FROM messages WHERE room = ? AND ts >= ? ORDER BY seq DESC LIMIT ?" room cutoff-ms take-n]))]
              (let [capped (cap-rows-by-bytes rows +max-replay-bytes+)
                    ordered (if forward? capped (vec (reverse capped)))
                    records (mapv (fn [row] {:seq (:seq row) :id (b/hex (:hash row)) :ts (num (:ts row)) :payload (:payload row)}) ordered)]
                {:records records
                 :has-more (boolean (and (seq records)
                                         (if forward?
                                           (js* "(~{} < ~{})" (:seq (peek records)) hi)
                                           (js* "(~{} > ~{})" (:seq (first records)) lo))))
                 :oldest-seq lo
                 :latest-seq hi}))))))))
