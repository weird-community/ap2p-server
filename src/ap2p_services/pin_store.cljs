(ns ap2p-services.pin-store
  "Per-app content-addressed CIDv1/CARv1 pin store backed by SQLite
  (`<data_dir>/<app_id>/pins.sqlite`, WAL, synchronous FULL, secure_delete ON,
  auto_vacuum INCREMENTAL).

  Every uploaded block or CARv1 section is verified against its raw SHA-256
  CIDv1 digest (`0x01 0x55 0x12 0x20 <32B>`, multibase 'b' base32lower)
  before anything is written. Blocks are deduplicated across pins, orphaned
  blocks are garbage-collected on expiry, ring-buffer eviction, and delete."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [sqlite-cljs.core :as sq]
            [sqlite-cljs.query :as q]
            [ap2p-services.binding :as b]
            [ap2p-services.pin-config :as pc]))

(def +marker-file+ ".ap2p-pins")
(def +cid-len+ 36)
(def +max-car-blocks+ 16385)
(def +max-block-bytes+ (* 1052672)) ;; 1 MiB + 4 KiB
(def +max-blob-bytes+ (* 256 1048576)) ;; 256 MiB
(def +min-chunk-size+ 4096)
(def +max-chunk-size+ 1048576)
(def +block-overhead+ 128)
(def +pin-overhead+ 128)
(def +ref-overhead+ 160)
(def ^:private base32-alphabet "abcdefghijklmnopqrstuvwxyz234567")

(def schema
  ["CREATE TABLE IF NOT EXISTS pins (seq INTEGER PRIMARY KEY AUTOINCREMENT, root_cid TEXT NOT NULL UNIQUE, ts INTEGER NOT NULL, bytes INTEGER NOT NULL, meta_bytes INTEGER NOT NULL DEFAULT 192, temp_block INTEGER NOT NULL DEFAULT 0)"
   "CREATE TABLE IF NOT EXISTS blocks (cid TEXT PRIMARY KEY, bytes INTEGER NOT NULL, data BLOB NOT NULL)"
   "CREATE TABLE IF NOT EXISTS pin_refs (seq INTEGER NOT NULL, ord INTEGER NOT NULL, cid TEXT NOT NULL, PRIMARY KEY (seq, ord))"
   "CREATE INDEX IF NOT EXISTS pin_refs_cid ON pin_refs (cid)"
   "CREATE INDEX IF NOT EXISTS pins_ts ON pins (ts)"])

(defn- num [x] (if (number? x) x (js/Number x)))

(defn- varint-len [n]
  (loop [v n k 1]
    (if (>= v 128) (recur (js/Math.floor (/ v 128)) (inc k)) k)))

(defn- accounted-bytes-in-db [db]
  (+ (num (or @(q/query-value! db "SELECT COALESCE(SUM(bytes), 0) AS n FROM blocks") 0))
     (num (or @(q/query-value! db "SELECT COALESCE(SUM(meta_bytes), 0) AS n FROM pins") 0))))

(defn- pin-count-in-db [db]
  (num (or @(q/query-value! db "SELECT COUNT(*) AS n FROM pins") 0)))

(defn- max-pins-for [limits]
  (let [max-app (pc/max-bytes limits)]
    (max 256 (min 65536 (quot max-app 4096)))))

(defn- max-blocks-for-car [car-len]
  (min +max-car-blocks+ (max 256 (inc (quot car-len 64)))))

;; ---------------------------------------------------------------------------
;; CIDv1 raw (0x55) sha2-256 (0x12 0x20) & canonical RFC 4648 base32lower
;; ---------------------------------------------------------------------------

(defn- bytes->u8 [x]
  (let [^js b (b/->bytes x)]
    (js/Uint8Array. (.-buffer b) (.-byteOffset b) (.-byteLength b))))

(defn cidv1-raw-bytes
  "Returns the 36-byte raw SHA-256 CIDv1 Uint8Array for DATA."
  [data]
  (let [digest (bytes->u8 (b/sha256 data))
        out (js/Uint8Array. +cid-len+)]
    (aset out 0 0x01)
    (aset out 1 0x55)
    (aset out 2 0x12)
    (aset out 3 0x20)
    (.set out digest 4)
    out))

(defn cidv1-verify-bytes
  "Constant-time check that DATA hashes to 36-byte raw SHA-256 CIDv1 CID-U8."
  [^js cid-u8 data]
  (and (= (.-length cid-u8) +cid-len+)
       (= (aget cid-u8 0) 0x01)
       (= (aget cid-u8 1) 0x55)
       (= (aget cid-u8 2) 0x12)
       (= (aget cid-u8 3) 0x20)
       (let [actual (cidv1-raw-bytes data)]
         (b/constant-time-equal? (b/base64 actual) (b/base64 cid-u8)))))

(defn cidv1-to-base32
  "Encodes 36-byte CIDv1 Uint8Array as multibase 'b' lowercase base32 without padding."
  [^js cid-u8]
  (let [sb (js/Array. "b")]
    (loop [i 0 acc 0 bits 0]
      (if (< i (.-length cid-u8))
        (let [acc1 (bit-or (bit-shift-left acc 8) (aget cid-u8 i))
              bits1 (+ bits 8)
              [acc2 bits2] (loop [a acc1 bt bits1]
                             (if (>= bt 5)
                               (let [bt' (- bt 5)
                                     idx (bit-and (unsigned-bit-shift-right a bt') 0x1f)]
                                 (.push sb (.charAt base32-alphabet idx))
                                 (recur a bt'))
                               [a bt]))]
          (recur (inc i) acc2 bits2))
        (do
          (when (pos? bits)
            (.push sb (.charAt base32-alphabet (bit-and (bit-shift-left acc (- 5 bits)) 0x1f))))
          (.join sb ""))))))

(defn cidv1-from-base32
  "Strictly parses a multibase 'b' base32lower raw SHA-256 CIDv1 string into Uint8Array, or nil."
  [s]
  (when (and (string? s) (= 59 (count s)) (str/starts-with? s "b"))
    (let [rest-s (subs s 1)
          out (js/Uint8Array. +cid-len+)]
      (loop [i 0 out-idx 0 acc 0 bits 0]
        (if (< i (count rest-s))
          (let [code (.charCodeAt rest-s i)
                val (cond
                      (and (>= code 97) (<= code 122)) (- code 97)
                      (and (>= code 50) (<= code 55)) (+ (- code 50) 26)
                      :else -1)]
            (if (neg? val)
              nil
              (let [acc1 (bit-or (bit-shift-left acc 5) val)
                    bits1 (+ bits 5)]
                (if (>= bits1 8)
                  (let [bits2 (- bits1 8)]
                    (when (< out-idx +cid-len+)
                      (aset out out-idx (bit-and (unsigned-bit-shift-right acc1 bits2) 0xff))
                      (recur (inc i) (inc out-idx) acc1 bits2)))
                  (recur (inc i) out-idx acc1 bits1)))))
          (when (and (= out-idx +cid-len+)
                     (or (zero? bits) (zero? (bit-and acc (dec (bit-shift-left 1 bits)))))
                     (= (aget out 0) 0x01)
                     (= (aget out 1) 0x55)
                     (= (aget out 2) 0x12)
                     (= (aget out 3) 0x20))
            out))))))

;; ---------------------------------------------------------------------------
;; CARv1 canonical varint + DAG-CBOR header parser / serializer
;; ---------------------------------------------------------------------------

(defn- write-uvarint! [^js arr n]
  (loop [v n]
    (if (>= v 128)
      (do (.push arr (bit-or (bit-and v 0x7f) 0x80))
          (recur (js/Math.floor (/ v 128))))
      (.push arr v))))

(defn- read-uvarint [^js buf pos]
  (loop [p pos val 0 mult 1 i 0]
    (when (and (< i 8) (< p (.-length buf)))
      (let [byte (aget buf p)
            val' (+ val (* (bit-and byte 0x7f) mult))]
        (if (< byte 0x80)
          (when-not (and (pos? i) (zero? byte))
            [val' (inc p)])
          (recur (inc p) val' (* mult 128) (inc i)))))))

(defn- decode-car-header [^js h]
  (when (and (pos? (.-length h)) (= (aget h 0) 0xa2))
    (let [roots (atom nil)
          ver (atom nil)
          ok? (loop [p 1 entries 0]
                (if (= entries 2)
                  (= p (.-length h))
                  (let [kh (when (< p (.-length h)) (aget h p))]
                    (when (and kh (<= 0x60 kh 0x77))
                      (let [klen (bit-and kh 0x1f)
                            kend (+ p 1 klen)]
                        (when (<= kend (.-length h))
                          (let [key (.toString (js/Buffer.from (.subarray h (inc p) kend)) "utf8")]
                            (cond
                              (= key "roots")
                              (when (and (nil? @roots) (< kend (.-length h)))
                                (let [ah (aget h kend)]
                                  (when (= ah 0x81)
                                    (let [cnt (bit-and ah 0x1f)
                                          res (loop [j 0 q (inc kend) acc []]
                                                (if (= j cnt)
                                                  [acc q]
                                                  (when (and (<= (+ q 41) (.-length h))
                                                             (= (aget h q) 0xd8)
                                                             (= (aget h (+ q 1)) 42)
                                                             (= (aget h (+ q 2)) 0x58)
                                                             (= (aget h (+ q 3)) 37)
                                                             (= (aget h (+ q 4)) 0x00))
                                                    (let [cid (.subarray h (+ q 5) (+ q 41))]
                                                      (when (and (= (aget cid 0) 0x01)
                                                                 (= (aget cid 1) 0x55)
                                                                 (= (aget cid 2) 0x12)
                                                                 (= (aget cid 3) 0x20))
                                                        (recur (inc j) (+ q 41) (conj acc cid)))))))]
                                      (when res
                                        (reset! roots (first res))
                                        (recur (second res) (inc entries)))))))
                              (= key "version")
                              (when (and (nil? @ver) (< kend (.-length h)) (= (aget h kend) 0x01))
                                (reset! ver 1)
                                (recur (inc kend) (inc entries)))
                              :else nil))))))))]
      (when (and ok? (= @ver 1) (seq @roots))
        @roots))))

(defn parse-and-verify-car
  "Parses CARv1 BYTES, rejecting malformed framing or any block whose SHA-256
   does not match its claimed raw CIDv1. Returns {:root-cid str :blocks [{:cid str :data Buffer}]}
   or {:error :bad-car | :cid-mismatch | :too-large}."
  [bytes max-bytes]
  (let [^js u8 (bytes->u8 bytes)]
    (cond
      (> (.-length u8) max-bytes) {:error :too-large}
      :else
      (let [hr (read-uvarint u8 0)]
        (if-not hr
          {:error :bad-car}
          (let [[hlen p0] hr
                hend (+ p0 hlen)]
            (if (or (zero? hlen) (> hlen 4096) (> hend (.-length u8)))
              {:error :bad-car}
              (let [roots (decode-car-header (.subarray u8 p0 hend))]
                (if-not roots
                  {:error :bad-car}
                  (let [root-cid (cidv1-to-base32 (first roots))
                        max-blocks (max-blocks-for-car (.-length u8))]
                    (loop [p hend blocks [] seen #{}]
                      (cond
                        (= p (.-length u8))
                        (cond
                          (empty? blocks) {:error :bad-car}
                          (not (contains? seen root-cid)) {:error :bad-car}
                          :else {:root-cid root-cid :blocks blocks})

                        (>= (count blocks) max-blocks)
                        {:error :too-large}

                        :else
                        (let [sr (read-uvarint u8 p)]
                          (if-not sr
                            {:error :bad-car}
                            (let [[slen p1] sr
                                  send (+ p1 slen)]
                              (cond
                                (or (<= slen +cid-len+) (> (- slen +cid-len+) +max-block-bytes+) (> send (.-length u8)))
                                {:error :bad-car}

                                :else
                                (let [cid-u8 (.subarray u8 p1 (+ p1 +cid-len+))
                                      data-len (- send (+ p1 +cid-len+))
                                      data-buf (js/Buffer.from (.-buffer u8) (+ (.-byteOffset u8) p1 +cid-len+) data-len)]
                                  (if-not (cidv1-verify-bytes cid-u8 data-buf)
                                    {:error :cid-mismatch}
                                    (let [cid-str (cidv1-to-base32 cid-u8)]
                                      (if (contains? seen cid-str)
                                        {:error :bad-car}
                                        (recur send
                                               (conj blocks {:cid cid-str :data data-buf})
                                               (conj seen cid-str))))))))))))))))))))))

(defn pack-car
  "Serializes ROOT-CID-STR and BLOCKS ([{:cid str :data Buffer}]) into a canonical CARv1 Buffer."
  [root-cid-str blocks]
  (let [root-u8 (cidv1-from-base32 root-cid-str)
        hdr (js/Array.)]
    (.push hdr 0xa2 0x65 0x72 0x6f 0x6f 0x74 0x73 0x81 0xd8 42 0x58 37 0x00)
    (dotimes [i +cid-len+] (.push hdr (aget root-u8 i)))
    (.push hdr 0x67 0x76 0x65 0x72 0x73 0x69 0x6f 0x6e 0x01)
    (let [hlen-bytes (js/Array.)
          _ (write-uvarint! hlen-bytes (.-length hdr))
          parts (js/Array.)]
      (.push parts (js/Buffer.from hlen-bytes))
      (.push parts (js/Buffer.from hdr))
      (doseq [{:keys [cid data]} blocks]
        (let [cid-u8 (cidv1-from-base32 cid)
              data-buf (js/Buffer.from data)
              slen-bytes (js/Array.)]
          (write-uvarint! slen-bytes (+ +cid-len+ (.-length data-buf)))
          (.push parts (js/Buffer.from slen-bytes))
          (.push parts (js/Buffer.from cid-u8))
          (.push parts data-buf)))
      (js/Buffer.concat parts))))

;; ---------------------------------------------------------------------------
;; SQLite store lifecycle & operations
;; ---------------------------------------------------------------------------

(defn open!
  ([dir] (open! dir b/now-ms))
  ([dir now-ms]
   (b/mkdirs! dir 0700)
   (b/write-private-text! (b/path-join dir +marker-file+) "ap2p-pins-v1\n")
   (let [path (b/path-join dir "pins.sqlite")
         fresh? (nil? (b/stat path))
         d (if fresh?
             (sq/db {:path path :journal-mode :delete :synchronous :full :safe-integers? false})
             (sq/db {:path path :journal-mode :wal :synchronous :full :safe-integers? false}))]
     (when fresh?
       @(q/exec! d "PRAGMA auto_vacuum = INCREMENTAL")
       @(sq/pragma! d :journal-mode :wal))
     @(q/exec! d "PRAGMA secure_delete = ON")
     @(q/exec! d schema)
     (let [cols @(q/query-all! d "PRAGMA table_info(pins)")]
       (when-not (some #(= "temp_block" (:name %)) cols)
         @(q/exec! d "ALTER TABLE pins ADD COLUMN temp_block INTEGER NOT NULL DEFAULT 0")))
     @(q/execute! d ["DELETE FROM blocks WHERE NOT EXISTS (SELECT 1 FROM pin_refs WHERE pin_refs.cid = blocks.cid)"])
     @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)")
     (let [total (accounted-bytes-in-db d)
           cnt (pin-count-in-db d)]
       (atom {:db d :dir dir :bytes total :pin-count cnt :now now-ms})))))

(defn close! [s]
  (let [d (:db @s)]
    (try @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)") (catch :default _ nil))
    (try (sq/close! d) (catch :default _ nil))))

(defn purge-and-close! [s]
  (let [d (:db @s)]
    (try
      @(q/execute! d ["DELETE FROM pin_refs"])
      @(q/execute! d ["DELETE FROM pins"])
      @(q/execute! d ["DELETE FROM blocks"])
      @(q/exec! d "PRAGMA incremental_vacuum")
      @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)")
      (catch :default _ nil))
    (swap! s assoc :bytes 0 :pin-count 0)
    (try (sq/close! d) (catch :default _ nil))))

(defn size [s] (:bytes @s))

(defn disk-bytes [s]
  (let [dir (:dir @s)
        main-sz (or (:size (b/stat (b/path-join dir "pins.sqlite"))) 0)
        wal-sz (or (:size (b/stat (b/path-join dir "pins.sqlite-wal"))) 0)]
    (+ main-sz wal-sz)))

(defn- gc-cids-in-tx! [tx candidate-cids]
  (let [seen (distinct candidate-cids)]
    (reduce (fn [freed cid]
              (if-let [row @(q/query-one! tx ["SELECT bytes FROM blocks WHERE cid = ? AND NOT EXISTS (SELECT 1 FROM pin_refs WHERE cid = ?)" cid cid])]
                (do @(q/execute! tx ["DELETE FROM blocks WHERE cid = ?" cid])
                    (+ freed (num (:bytes row))))
                freed))
            0
            seen)))

(defn- delete-pin-seq-in-tx! [tx seq-id]
  (let [meta (num (or @(q/query-value! tx ["SELECT meta_bytes FROM pins WHERE seq = ?" seq-id]) 0))
        cids (mapv :cid @(q/query-all! tx ["SELECT cid FROM pin_refs WHERE seq = ?" seq-id]))]
    @(q/execute! tx ["DELETE FROM pin_refs WHERE seq = ?" seq-id])
    @(q/execute! tx ["DELETE FROM pins WHERE seq = ?" seq-id])
    [(+ meta (gc-cids-in-tx! tx cids)) (count cids)]))

(defn- evict-in-tx!
  ([tx limits now-ms keep-seq]
   (evict-in-tx! tx limits now-ms keep-seq (accounted-bytes-in-db tx) (pin-count-in-db tx)))
  ([tx limits now-ms keep-seq start-bytes start-pin-count]
   (let [cutoff (- now-ms (pc/ttl-ms limits))
         expired-rows @(q/query-all! tx ["SELECT seq FROM pins WHERE ts < ?" cutoff])
         removed (atom 0)
         exp-cnt (atom 0)
         after-exp (reduce (fn [cur r]
                             (let [[freed cnt] (delete-pin-seq-in-tx! tx (:seq r))]
                               (swap! removed + cnt)
                               (swap! exp-cnt inc)
                               (max 0 (- cur freed))))
                           start-bytes
                           expired-rows)
         max-b (pc/max-bytes limits)
         max-p (max-pins-for limits)]
     (loop [cur after-exp
            pcnt (max 0 (- start-pin-count @exp-cnt))]
       (if (and (<= cur max-b) (<= pcnt max-p))
         [cur @removed pcnt]
         (let [oldest @(q/query-one! tx (if keep-seq
                                          ["SELECT seq FROM pins WHERE seq <> ? ORDER BY ts ASC, seq ASC LIMIT 1" keep-seq]
                                          ["SELECT seq FROM pins ORDER BY ts ASC, seq ASC LIMIT 1"]))]
           (if-not oldest
             [cur @removed pcnt]
             (let [[freed cnt] (delete-pin-seq-in-tx! tx (:seq oldest))]
               (swap! removed + cnt)
               (recur (max 0 (- cur freed)) (max 0 (dec pcnt)))))))))))

(defn- insert-car-blocks-in-tx! [tx seq-id blocks]
  (loop [bs blocks idx 0 inserted 0]
    (if (empty? bs)
      inserted
      (let [{:keys [cid data]} (first bs)
            acct-sz (+ +block-overhead+ (.-length data))
            has? @(q/query-one! tx ["SELECT 1 FROM blocks WHERE cid = ?" cid])]
        (when-not has?
          @(q/execute! tx ["INSERT INTO blocks (cid, bytes, data) VALUES (?, ?, ?)" cid acct-sz data]))
        @(q/execute! tx ["INSERT INTO pin_refs (seq, ord, cid) VALUES (?, ?, ?)" seq-id idx cid])
        (recur (rest bs) (inc idx) (if has? inserted (+ inserted acct-sz)))))))

(defn store-car!
  ([s car-bytes limits now-ms]
   (store-car! s car-bytes limits now-ms true))
  ([s car-bytes limits now-ms can-overwrite?]
   (let [max-car (pc/max-car-bytes limits)
         max-app (pc/max-bytes limits)
         parsed (parse-and-verify-car car-bytes (min max-car max-app))]
     (if (:error parsed)
       (p/resolved parsed)
       (let [{:keys [root-cid blocks]} parsed
             d (:db @s)
             total-blk-bytes (reduce + 0 (map #(.-length (:data %)) blocks))
             meta-bytes (+ +pin-overhead+ (* +ref-overhead+ (count blocks)))
             worst-case-bytes (+ total-blk-bytes meta-bytes (* +block-overhead+ (count blocks)))]
         (if (> worst-case-bytes max-app)
           (p/resolved {:error :too-large})
           (p/let [[res new-bytes new-cnt]
                   (q/transact!
                    d
                    (fn [tx]
                      (let [cutoff (- now-ms (pc/ttl-ms limits))
                            existing @(q/query-one! tx ["SELECT seq, ts, bytes, meta_bytes, temp_block FROM pins WHERE root_cid = ?" root-cid])]
                        (if existing
                          (let [seq-id (:seq existing)
                                existing-meta (num (or (:meta-bytes existing) 0))
                                existing-ref-rows @(q/query-all! tx ["SELECT cid FROM pin_refs WHERE seq = ? ORDER BY ord ASC" seq-id])
                                existing-cids (mapv :cid existing-ref-rows)
                                complete? (and (= existing-cids (mapv :cid blocks))
                                               (every? (fn [{:keys [cid]}]
                                                         (some? @(q/query-one! tx ["SELECT 1 FROM blocks WHERE cid = ?" cid])))
                                                       blocks))
                                replaceable? (or can-overwrite?
                                                 (= 1 (num (or (:temp-block existing) 0)))
                                                 (< (num (:ts existing)) cutoff))]
                            (cond
                              complete?
                              (do @(q/execute! tx ["UPDATE pins SET ts = ?, temp_block = 0 WHERE seq = ?" now-ms seq-id])
                                  [{:cid root-cid :bytes (num (:bytes existing)) :blocks (count blocks) :ts now-ms :deduped true}
                                   (:bytes @s) (:pin-count @s 0)])
                              (not replaceable?)
                              [{:error :pin-exists} (:bytes @s) (:pin-count @s 0)]
                              :else
                              (do
                                @(q/execute! tx ["DELETE FROM pin_refs WHERE seq = ?" seq-id])
                                (let [ins-b (insert-car-blocks-in-tx! tx seq-id blocks)
                                      freed-b (gc-cids-in-tx! tx existing-cids)
                                      est-b (max 0 (+ (:bytes @s) ins-b (- meta-bytes existing-meta) (- freed-b)))
                                      est-cnt (:pin-count @s 0)]
                                  @(q/execute! tx ["UPDATE pins SET ts = ?, bytes = ?, meta_bytes = ?, temp_block = 0 WHERE seq = ?" now-ms total-blk-bytes meta-bytes seq-id])
                                  (let [[cur _ pcnt] (evict-in-tx! tx limits now-ms seq-id est-b est-cnt)]
                                    [{:cid root-cid :bytes total-blk-bytes :blocks (count blocks) :ts now-ms :deduped false} cur pcnt])))))
                          (let [_ @(q/execute! tx ["INSERT INTO pins (root_cid, ts, bytes, meta_bytes, temp_block) VALUES (?, ?, ?, ?, 0)" root-cid now-ms total-blk-bytes meta-bytes])
                                seq-id (num @(q/query-value! tx ["SELECT seq FROM pins WHERE root_cid = ?" root-cid]))
                                ins-b (insert-car-blocks-in-tx! tx seq-id blocks)
                                est-b (+ (:bytes @s) ins-b meta-bytes)
                                est-cnt (inc (:pin-count @s 0))
                                [cur _ pcnt] (evict-in-tx! tx limits now-ms seq-id est-b est-cnt)]
                            [{:cid root-cid :bytes total-blk-bytes :blocks (count blocks) :ts now-ms :deduped false} cur pcnt])))))]
             (swap! s assoc :bytes new-bytes :pin-count new-cnt)
             res)))))))

(defn exact-car-size
  "Returns exact serialized CARv1 byte length for ROOT-CID, or nil if missing/expired."
  [s root-cid limits now-ms]
  (let [d (:db @s)
        cutoff (- now-ms (pc/ttl-ms limits))]
    (p/do
      (when-let [pin @(q/query-one! d ["SELECT seq FROM pins WHERE root_cid = ? AND ts >= ?" root-cid cutoff])]
        (let [rows @(q/query-all! d ["SELECT LENGTH(b.data) AS len FROM pin_refs r JOIN blocks b ON b.cid = r.cid WHERE r.seq = ? ORDER BY r.ord ASC" (:seq pin)])]
          (when (seq rows)
            (let [hdr-len 58]
              (reduce (fn [acc r]
                        (let [sec (+ +cid-len+ (num (:len r)))]
                          (+ acc (varint-len sec) sec)))
                      (+ (varint-len hdr-len) hdr-len)
                      rows))))))))

(defn read-car-bounded!
  "Checks exact serialized CARv1 size against MAX-CAR and reads/packs in one
   synchronous step to avoid a size-check-vs-read race. Returns Buffer, nil if
   missing/expired, or {:error :too-large}."
  [s root-cid limits now-ms max-car]
  (let [d (:db @s)
        cutoff (- now-ms (pc/ttl-ms limits))]
    (p/do
      (when-let [pin @(q/query-one! d ["SELECT seq FROM pins WHERE root_cid = ? AND ts >= ?" root-cid cutoff])]
        (let [len-rows @(q/query-all! d ["SELECT LENGTH(b.data) AS len FROM pin_refs r JOIN blocks b ON b.cid = r.cid WHERE r.seq = ? ORDER BY r.ord ASC" (:seq pin)])]
          (when (seq len-rows)
            (let [hdr-len 58
                  total (reduce (fn [acc r]
                                  (let [sec (+ +cid-len+ (num (:len r)))]
                                    (+ acc (varint-len sec) sec)))
                                (+ (varint-len hdr-len) hdr-len)
                                len-rows)]
              (if (> total max-car)
                {:error :too-large}
                (let [rows @(q/query-all! d ["SELECT b.cid AS cid, b.data AS data FROM pin_refs r JOIN blocks b ON b.cid = r.cid WHERE r.seq = ? ORDER BY r.ord ASC" (:seq pin)])]
                  (when (seq rows)
                    (pack-car root-cid (mapv (fn [r] {:cid (:cid r) :data (:data r)}) rows))))))))))))

(defn read-car!
  [s root-cid limits now-ms]
  (let [d (:db @s)
        cutoff (- now-ms (pc/ttl-ms limits))]
    (p/do
      (when-let [pin @(q/query-one! d ["SELECT seq FROM pins WHERE root_cid = ? AND ts >= ?" root-cid cutoff])]
        (let [rows @(q/query-all! d ["SELECT b.cid AS cid, b.data AS data FROM pin_refs r JOIN blocks b ON b.cid = r.cid WHERE r.seq = ? ORDER BY r.ord ASC" (:seq pin)])]
          (when (seq rows)
            (pack-car root-cid (mapv (fn [r] {:cid (:cid r) :data (:data r)}) rows))))))))

(defn store-block!
  "Stores a single verified non-empty raw CIDv1 block as a 1-block self-pin."
  [s cid-str data limits now-ms]
  (let [cid-u8 (cidv1-from-base32 cid-str)
        data-buf (js/Buffer.from data)]
    (cond
      (nil? cid-u8) (p/resolved {:error :bad-cid})
      (zero? (.-length data-buf)) (p/resolved {:error :empty-block})
      (> (.-length data-buf) +max-block-bytes+) (p/resolved {:error :too-large})
      (not (cidv1-verify-bytes cid-u8 data-buf)) (p/resolved {:error :cid-mismatch})
      :else
      (let [d (:db @s)
            sz (.-length data-buf)
            acct-sz (+ +block-overhead+ sz)
            meta-bytes (+ +pin-overhead+ +ref-overhead+)]
        (p/let [[res new-bytes new-cnt]
                (q/transact!
                 d
                 (fn [tx]
                   (let [existing @(q/query-one! tx ["SELECT seq FROM pins WHERE root_cid = ?" cid-str])
                         has-blk? (some? @(q/query-one! tx ["SELECT 1 FROM blocks WHERE cid = ?" cid-str]))]
                     (if (and existing has-blk?)
                       (do @(q/execute! tx ["UPDATE pins SET ts = ? WHERE seq = ?" now-ms (:seq existing)])
                           [{:cid cid-str :bytes sz :deduped true :ts now-ms}
                            (:bytes @s) (:pin-count @s 0)])
                       (let [delta-bytes (+ (if has-blk? 0 acct-sz)
                                            (if existing 0 meta-bytes))
                             next-est (+ (:bytes @s) delta-bytes)
                             next-cnt (+ (:pin-count @s 0) (if existing 0 1))
                             seq-id (if existing
                                      (do @(q/execute! tx ["UPDATE pins SET ts = ?, bytes = ?, meta_bytes = ? WHERE seq = ?" now-ms sz meta-bytes (:seq existing)])
                                          (:seq existing))
                                      (do @(q/execute! tx ["INSERT INTO pins (root_cid, ts, bytes, meta_bytes, temp_block) VALUES (?, ?, ?, ?, 1)" cid-str now-ms sz meta-bytes])
                                          (num @(q/query-value! tx ["SELECT seq FROM pins WHERE root_cid = ?" cid-str]))))]
                         (when-not has-blk?
                           @(q/execute! tx ["INSERT INTO blocks (cid, bytes, data) VALUES (?, ?, ?)" cid-str acct-sz data-buf]))
                         @(q/execute! tx ["DELETE FROM pin_refs WHERE seq = ?" seq-id])
                         @(q/execute! tx ["INSERT INTO pin_refs (seq, ord, cid) VALUES (?, ?, ?)" seq-id 0 cid-str])
                         (if (and (<= next-est (pc/max-bytes limits))
                                  (<= next-cnt (max-pins-for limits)))
                           [{:cid cid-str :bytes sz :deduped false :ts now-ms} next-est next-cnt]
                           (let [[cur _ pcnt] (evict-in-tx! tx limits now-ms seq-id next-est next-cnt)]
                             [{:cid cid-str :bytes sz :deduped false :ts now-ms} cur pcnt])))))))]
          (swap! s assoc :bytes new-bytes :pin-count new-cnt)
          res)))))

(def ^:private manifest-keys #{"v" "chunk_size" "size" "merkle_root" "chunks"})

(defn- valid-b64url-32? [s]
  (and (string? s)
       (re-matches #"[A-Za-z0-9_-]{43}" s)
       (let [rb (.from js/Buffer s "base64url")]
         (and (= 32 (.-length rb))
              (= s (.toString rb "base64url"))))))

(defn parse-and-validate-manifest
  "Validates raw AP2B BlobManifest JSON bytes against ROOT-CID (base32lower
   raw SHA-256 CIDv1). Returns {:manifest-buf Buffer :chunks [...] :distinct-chunks [...]}
   or {:error keyword}."
  [root-cid manifest-bytes]
  (let [root-u8 (cidv1-from-base32 root-cid)
        manifest-buf (js/Buffer.from manifest-bytes)]
    (cond
      (nil? root-u8) {:error :bad-cid}
      (zero? (.-length manifest-buf)) {:error :empty-body}
      (> (.-length manifest-buf) +max-block-bytes+) {:error :too-large}
      (not (cidv1-verify-bytes root-u8 manifest-buf)) {:error :cid-mismatch}
      :else
      (let [parsed (b/json-parse-safe (.toString manifest-buf "utf8"))]
        (if (or (= ::b/invalid parsed) (not (map? parsed)) (not= manifest-keys (set (keys parsed))))
          {:error :bad-manifest}
          (let [v (get parsed "v")
                cs (get parsed "chunk_size")
                sz (get parsed "size")
                mr (get parsed "merkle_root")
                chunks (get parsed "chunks")]
            (cond
              (not (and (number? v) (js/Number.isInteger v) (= 1 v))) {:error :bad-manifest}
              (not (and (number? cs) (js/Number.isInteger cs) (<= +min-chunk-size+ cs +max-chunk-size+))) {:error :bad-manifest}
              (not (and (number? sz) (js/Number.isSafeInteger sz) (<= 0 sz +max-blob-bytes+))) {:error :bad-manifest}
              (not (valid-b64url-32? mr)) {:error :bad-manifest}
              (not (vector? chunks)) {:error :bad-manifest}
              :else
              (let [expected-count (if (zero? sz) 1 (js/Math.ceil (/ sz cs)))]
                (cond
                  (> expected-count (dec +max-car-blocks+)) {:error :too-large}
                  (not= (count chunks) expected-count) {:error :bad-manifest}
                  (not (every? (fn [c] (and (string? c) (not= c root-cid) (some? (cidv1-from-base32 c)))) chunks)) {:error :bad-manifest}
                  :else {:manifest-buf manifest-buf
                         :chunk-size cs
                         :total-size sz
                         :chunks chunks
                         :distinct-chunks (vec (distinct chunks))})))))))))

(defn- insert-ref-cids-in-tx! [tx seq-id cids]
  (loop [batches (partition-all 250 (map-indexed vector cids))]
    (when-let [batch (first batches)]
      (let [bvec (vec batch)
            vals-sql (str/join "," (repeat (count bvec) "(?,?,?)"))
            params (reduce (fn [acc [idx cid]] (conj acc seq-id idx cid))
                           [(str "INSERT INTO pin_refs (seq, ord, cid) VALUES " vals-sql)]
                           bvec)]
        @(q/execute! tx params))
      (recur (rest batches)))))

(defn- placeholders [n]
  (str/join "," (repeat n "?")))

(defn- collapse-temp-self-pins! [tx distinct-chunks]
  (loop [batches (partition-all 400 distinct-chunks)
         freed-meta 0
         removed-pins 0]
    (if-let [batch (first batches)]
      (let [bvec (vec batch)
            ph (placeholders (count bvec))
            rows @(q/query-all! tx (into [(str "SELECT seq, meta_bytes FROM pins WHERE temp_block = 1 AND root_cid IN (" ph ")")] bvec))]
        (if (empty? rows)
          (recur (rest batches) freed-meta removed-pins)
          (let [seqs (mapv :seq rows)
                sph (placeholders (count seqs))
                m (reduce + 0 (map #(num (or (:meta-bytes %) 0)) rows))]
            @(q/execute! tx (into [(str "DELETE FROM pin_refs WHERE seq IN (" sph ")")] seqs))
            @(q/execute! tx (into [(str "DELETE FROM pins WHERE seq IN (" sph ")")] seqs))
            (recur (rest batches) (+ freed-meta m) (+ removed-pins (count rows))))))
      [freed-meta removed-pins])))

(defn- check-chunks-present! [tx distinct-chunks cutoff]
  (loop [batches (partition-all 400 distinct-chunks)
         lens {}
         miss []
         sum-b 0]
    (cond
      (>= (count miss) 32) [miss lens sum-b]
      (empty? batches) [miss lens sum-b]
      :else
      (let [bvec (vec (first batches))
            ph (placeholders (count bvec))
            sql (str "SELECT DISTINCT b.cid AS cid, b.bytes AS acct_bytes FROM blocks b "
                     "JOIN pin_refs r ON r.cid = b.cid JOIN pins p ON p.seq = r.seq "
                     "WHERE p.ts >= ? AND b.cid IN (" ph ")")
            rows @(q/query-all! tx (into [sql cutoff] bvec))
            found (reduce (fn [acc r]
                            (assoc acc (:cid r) (max 0 (- (num (:acct-bytes r)) +block-overhead+))))
                          {}
                          rows)
            next-miss (reduce (fn [acc c]
                                (cond
                                  (>= (count acc) 32) (reduced acc)
                                  (contains? found c) acc
                                  :else (conj acc c)))
                              miss
                              bvec)
            next-sum (reduce + sum-b (vals found))]
        (recur (rest batches) (merge lens found) next-miss next-sum)))))

(defn commit-manifest!
  "Atomically commits an AP2B BlobManifest JSON block at ROOT-CID after
   verifying every referenced chunk exists as an unexpired block. Collapses
   temporary single-block self-pins (temp_block = 1) for referenced chunks so
   quota/meta_bytes are never double-counted."
  ([s root-cid manifest-bytes limits now-ms]
   (commit-manifest! s root-cid manifest-bytes limits now-ms true))
  ([s root-cid manifest-bytes limits now-ms can-overwrite?]
   (let [parsed (parse-and-validate-manifest root-cid manifest-bytes)]
     (if (:error parsed)
       (p/resolved parsed)
       (let [{:keys [manifest-buf chunk-size total-size chunks distinct-chunks]} parsed
             max-app (pc/max-bytes limits)
             cutoff (- now-ms (pc/ttl-ms limits))
             all-cids (into [root-cid] distinct-chunks)
             d (:db @s)]
         (p/let [[res new-bytes new-cnt]
                 (q/transact!
                  d
                  (fn [tx]
                    ;; Fast path: short-circuit deduped re-commit before scanning chunks
                    (let [existing @(q/query-one! tx ["SELECT seq, ts, bytes, meta_bytes, temp_block FROM pins WHERE root_cid = ?" root-cid])
                          existing-cids (when existing (mapv :cid @(q/query-all! tx ["SELECT cid FROM pin_refs WHERE seq = ? ORDER BY ord ASC" (:seq existing)])))
                          has-root-blk? (when existing (some? @(q/query-one! tx ["SELECT 1 FROM blocks WHERE cid = ?" root-cid])))
                          fast-complete? (and existing has-root-blk? (= existing-cids all-cids) (zero? (num (or (:temp-block existing) 0))))]
                      (if fast-complete?
                        (do @(q/execute! tx ["UPDATE pins SET ts = ?, temp_block = 0 WHERE seq = ?" now-ms (:seq existing)])
                            [{:cid root-cid :bytes (num (:bytes existing)) :blocks (count all-cids) :ts now-ms :deduped true}
                             (:bytes @s) (:pin-count @s 0)])
                        (let [[missing lengths sum-distinct] (check-chunks-present! tx distinct-chunks cutoff)]
                          (if (seq missing)
                            [{:error :missing-blocks :missing missing} (:bytes @s) (:pin-count @s 0)]
                            (let [sum-chunks (reduce + 0 (map #(get lengths % 0) chunks))
                                  max-chunk-raw (+ chunk-size 16)
                                  bad-chunk-len? (or (some #(> (get lengths % 0) max-chunk-raw) distinct-chunks)
                                                     (> sum-chunks (+ total-size (* (count chunks) 16) 16)))]
                              (if bad-chunk-len?
                                [{:error :bad-manifest} (:bytes @s) (:pin-count @s 0)]
                                (let [manifest-len (.-length manifest-buf)
                                      manifest-acct (+ +block-overhead+ manifest-len)
                                      total-blk-bytes (+ manifest-len sum-distinct)
                                      meta-bytes (+ +pin-overhead+ (* +ref-overhead+ (count all-cids)))
                                      worst-case-bytes (+ total-blk-bytes meta-bytes (* +block-overhead+ (count all-cids)))]
                                  (if (> worst-case-bytes max-app)
                                    [{:error :too-large} (:bytes @s) (:pin-count @s 0)]
                                    (if existing
                                      (let [seq-id (:seq existing)
                                            existing-meta (num (or (:meta-bytes existing) 0))
                                            complete? (and has-root-blk? (= existing-cids all-cids))
                                            replaceable? (or can-overwrite?
                                                             (= 1 (num (or (:temp-block existing) 0)))
                                                             (< (num (:ts existing)) cutoff))]
                                        (if (and (not complete?) (not replaceable?))
                                          [{:error :pin-exists} (:bytes @s) (:pin-count @s 0)]
                                          (do
                                            (when-not has-root-blk?
                                              @(q/execute! tx ["INSERT INTO blocks (cid, bytes, data) VALUES (?, ?, ?)" root-cid manifest-acct manifest-buf]))
                                            @(q/execute! tx ["DELETE FROM pin_refs WHERE seq = ?" seq-id])
                                            (insert-ref-cids-in-tx! tx seq-id all-cids)
                                            (let [[c-meta c-pins] (collapse-temp-self-pins! tx distinct-chunks)
                                                  freed-b (gc-cids-in-tx! tx existing-cids)
                                                  est-b (max 0 (+ (:bytes @s)
                                                                  (if has-root-blk? 0 manifest-acct)
                                                                  (- meta-bytes existing-meta)
                                                                  (- c-meta)
                                                                  (- freed-b)))
                                                  est-cnt (max 1 (- (:pin-count @s 0) c-pins))]
                                              @(q/execute! tx ["UPDATE pins SET ts = ?, bytes = ?, meta_bytes = ?, temp_block = 0 WHERE seq = ?" now-ms total-blk-bytes meta-bytes seq-id])
                                              (let [[cur _ pcnt] (evict-in-tx! tx limits now-ms seq-id est-b est-cnt)]
                                                [{:cid root-cid :bytes total-blk-bytes :blocks (count all-cids) :ts now-ms :deduped complete?} cur pcnt])))))
                                      (let [has-root-blk? (some? @(q/query-one! tx ["SELECT 1 FROM blocks WHERE cid = ?" root-cid]))]
                                        (when-not has-root-blk?
                                          @(q/execute! tx ["INSERT INTO blocks (cid, bytes, data) VALUES (?, ?, ?)" root-cid manifest-acct manifest-buf]))
                                        @(q/execute! tx ["INSERT INTO pins (root_cid, ts, bytes, meta_bytes, temp_block) VALUES (?, ?, ?, ?, 0)" root-cid now-ms total-blk-bytes meta-bytes])
                                        (let [seq-id (num @(q/query-value! tx ["SELECT seq FROM pins WHERE root_cid = ?" root-cid]))]
                                          (insert-ref-cids-in-tx! tx seq-id all-cids)
                                          (let [[c-meta c-pins] (collapse-temp-self-pins! tx distinct-chunks)
                                                est-b (max 0 (+ (:bytes @s)
                                                                (if has-root-blk? 0 manifest-acct)
                                                                meta-bytes
                                                                (- c-meta)))
                                                est-cnt (max 1 (- (inc (:pin-count @s 0)) c-pins))
                                                [cur _ pcnt] (evict-in-tx! tx limits now-ms seq-id est-b est-cnt)]
                                            [{:cid root-cid :bytes total-blk-bytes :blocks (count all-cids) :ts now-ms :deduped false} cur pcnt]))))))))))))))]
           (swap! s assoc :bytes new-bytes :pin-count new-cnt)
           res))))))

(defn read-block!
  [s cid-str limits now-ms]
  (let [d (:db @s)
        cutoff (- now-ms (pc/ttl-ms limits))]
    (p/do
      (some-> @(q/query-one! d ["SELECT b.data AS data FROM blocks b JOIN pin_refs r ON r.cid = b.cid JOIN pins p ON p.seq = r.seq WHERE b.cid = ? AND p.ts >= ? LIMIT 1" cid-str cutoff])
              :data))))

(defn has-block?
  [s cid-str limits now-ms]
  (let [d (:db @s)
        cutoff (- now-ms (pc/ttl-ms limits))]
    (p/do
      (some? @(q/query-one! d ["SELECT 1 AS ok FROM blocks b JOIN pin_refs r ON r.cid = b.cid JOIN pins p ON p.seq = r.seq WHERE b.cid = ? AND p.ts >= ? LIMIT 1" cid-str cutoff])))))

(defn inspect-pin
  [s root-cid limits now-ms]
  (let [d (:db @s)
        cutoff (- now-ms (pc/ttl-ms limits))]
    (p/do
      (when-let [r @(q/query-one! d ["SELECT seq, root_cid, ts, bytes FROM pins WHERE root_cid = ? AND ts >= ?" root-cid cutoff])]
        (let [cnt (num (or @(q/query-value! d ["SELECT COUNT(*) AS n FROM pin_refs WHERE seq = ?" (:seq r)]) 0))]
          {:cid (:root-cid r)
           :bytes (num (:bytes r))
           :blocks cnt
           :expires_at (+ (js/Math.floor (/ (num (:ts r)) 1000)) (js/Math.floor (/ (pc/ttl-ms limits) 1000)))})))))

(defn delete-pin!
  [s root-cid]
  (let [d (:db @s)]
    (p/let [[removed? new-bytes new-cnt]
            (q/transact! d
                         (fn [tx]
                           (if-let [r @(q/query-one! tx ["SELECT seq FROM pins WHERE root_cid = ?" root-cid])]
                             (let [[freed _] (delete-pin-seq-in-tx! tx (:seq r))]
                               [true (max 0 (- (:bytes @s) freed)) (max 0 (dec (:pin-count @s 1)))])
                             [false (:bytes @s) (:pin-count @s 0)])))]
      (swap! s assoc :bytes new-bytes :pin-count new-cnt)
      (when removed?
        (try @(q/exec! d "PRAGMA incremental_vacuum") (catch :default _ nil)))
      removed?)))

(defn sweep!
  [s limits now-ms]
  (let [d (:db @s)]
    (p/let [[new-bytes removed new-cnt] (q/transact! d (fn [tx] (evict-in-tx! tx limits now-ms nil)))]
      (swap! s assoc :bytes new-bytes :pin-count new-cnt)
      (when (pos? removed) @(q/exec! d "PRAGMA incremental_vacuum"))
      @(q/exec! d "PRAGMA wal_checkpoint(TRUNCATE)")
      removed)))
