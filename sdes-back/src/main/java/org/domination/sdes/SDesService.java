package org.domination.sdes;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/**
 * SDes 服务：提供按字节加密/解密、字符串分组（ASCII）、暴力破解函数
 */
public class SDesService {

    /** 加密单字节（0..255） */
    public static int encryptByte(int plainByte, int[] key10) {
        int[] bits = SDes.byteToBits(plainByte);
        int[] cipherBits = SDes.encryptBlock(bits, key10);
        return SDes.bitsToByte(cipherBits);
    }

    /** 解密单字节 */
    public static int decryptByte(int cipherByte, int[] key10) {
        int[] bits = SDes.byteToBits(cipherByte);
        int[] plainBits = SDes.decryptBlock(bits, key10);
        return SDes.bitsToByte(plainBits);
    }

    /** 对 ASCII 字符串逐字节加密，返回字节数组（可能不是可打印字符） */
    public static byte[] encryptStringAscii(String plain, int[] key10) {
        byte[] src = plain.getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[src.length];
        for (int i = 0; i < src.length; i++) {
            int pb = src[i] & 0xFF;
            int cb = encryptByte(pb, key10);
            out[i] = (byte) cb;
        }
        return out;
    }

    /** 解密字节数组为 ASCII（解密可能得到不可打印字符） */
    public static String decryptToAsciiString(byte[] ciphertext, int[] key10) {
        byte[] out = new byte[ciphertext.length];
        for (int i = 0; i < ciphertext.length; i++) {
            int cb = ciphertext[i] & 0xFF;
            int pb = decryptByte(cb, key10);
            out[i] = (byte) pb;
        }
        return new String(out, StandardCharsets.US_ASCII);
    }

    /** 将二进制字符串形式（如 "01010101"）转换为字节数组 */
    public static byte[] bitStringToBytes(String bitStr) {
        int len = bitStr.length();
        if (len % 8 != 0) throw new IllegalArgumentException("Bit string length must be multiple of 8");
        byte[] res = new byte[len/8];
        for (int i = 0; i < res.length; i++) {
            String byteBits = bitStr.substring(i*8, i*8+8);
            int v = Integer.parseInt(byteBits, 2);
            res[i] = (byte) v;
        }
        return res;
    }

    /** 将字节数组转为二进制字符串 */
    public static String bytesToBitString(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data) {
            sb.append(String.format("%8s", Integer.toBinaryString(b & 0xFF)).replace(' ', '0'));
        }
        return sb.toString();
    }

    // ----------------- 暴力破解 -----------------
    public static class BruteForceResult {
        // foundKeys: 每个 entry 是 Map<String,String> 包括 key10, k1, k2
        public List<Map<String,String>> foundKeys = new ArrayList<>();
        public Duration duration;
        public long attempts;
    }

    /**
     * 暴力破解（改进版）
     * plainCipherPairs: List<int[]> 每个元素是 {plainByte, cipherByte}
     * threadCount: 使用线程数
     */
    public static BruteForceResult bruteForceSingleBytePairs(List<int[]> plainCipherPairs, int threadCount) throws InterruptedException, ExecutionException {
        Instant start = Instant.now();
        final int TOTAL_KEYS = 1 << 10; // 1024
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, threadCount));
        List<Future<List<Map<String,String>>>> futures = new ArrayList<>();

        final int chunk = 64; // 每个任务尝试的密钥数量，可调

        for (int base = 0; base < TOTAL_KEYS; base += chunk) {
            final int from = base;
            final int to = Math.min(TOTAL_KEYS, base + chunk);
            futures.add(pool.submit(() -> {
                List<Map<String,String>> localMatches = new ArrayList<>();
                for (int k = from; k < to; k++) {
                    // 这里确保 keyStr 固定 10 位
                    String key10 = String.format("%10s", Integer.toBinaryString(k & 0x3FF)).replace(' ', '0');
                    int[] keyBits = SDes.keyStringToBits(key10);

                    boolean ok = true;
                    for (int[] pair : plainCipherPairs) {
                        int p = pair[0];
                        int c = pair[1];
                        int enc = SDesService.encryptByte(p, keyBits);
                        if (enc != c) { ok = false; break; }
                    }

                    if (ok) {
                        // 计算子密钥 k1,k2 (请确保 SDes.generateSubKeys 为 public static)
                        int[][] subKeys = SDes.generateSubKeys(keyBits); // subKeys[0] = k1, subKeys[1] = k2
                        String k1 = SDes.bitsToString(subKeys[0]); // 8-bit string
                        String k2 = SDes.bitsToString(subKeys[1]);

                        Map<String,String> entry = new HashMap<>();
                        entry.put("key10", key10); // 主密钥（10位）
                        entry.put("k1", k1);       // 子密钥1（8位）
                        entry.put("k2", k2);       // 子密钥2（8位）
                        localMatches.add(entry);
                    }
                }
                return localMatches;
            }));
        }

        List<Map<String,String>> allMatches = new ArrayList<>();
        for (Future<List<Map<String,String>>> f : futures) {
            List<Map<String,String>> part = f.get();
            if (part != null) allMatches.addAll(part);
        }

        pool.shutdownNow();
        Instant end = Instant.now();

        BruteForceResult res = new BruteForceResult();
        res.foundKeys = allMatches;
        res.duration = Duration.between(start, end);
        res.attempts = TOTAL_KEYS;
        return res;
    }
}
