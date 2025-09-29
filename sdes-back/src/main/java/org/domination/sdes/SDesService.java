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
        public List<String> foundKeys = new ArrayList<>();
        public Duration duration;
        public long attempts;
    }

    /**
     * 暴力破解：给定若干明/密文字节对（每对长度为1字节），尝试所有 1024 个 10-bit 密钥
     * 支持多线程（线程数由 param 指定）
     * 返回匹配到的所有 key (二进制字符串形式)
     */
    public static BruteForceResult bruteForceSingleBytePairs(List<int[]> plainCipherPairs, int threadCount) throws InterruptedException, ExecutionException {
        Instant start = Instant.now();
        final long TOTAL_KEYS = 1<<10; // 1024
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, threadCount));
        List<Future<List<String>>> futures = new ArrayList<>();

        // 将密钥空间切分给任务
        int chunk = 64; // 每个任务尝试多少 key（可调整）
        for (int base=0; base<TOTAL_KEYS; base+=chunk) {
            final int from = base;
            final int to = (int)Math.min(TOTAL_KEYS, base+chunk);
            futures.add(pool.submit(() -> {
                List<String> localMatches = new ArrayList<>();
                for (int k = from; k < to; k++) {
                    String keyStr = String.format("%10s", Integer.toBinaryString(k)).replace(' ', '0');
                    int[] keyBits = SDes.keyStringToBits(keyStr);
                    boolean ok = true;
                    for (int[] pair : plainCipherPairs) {
                        int p = pair[0];
                        int c = pair[1];
                        int enc = encryptByte(p, keyBits);
                        if (enc != c) {
                            ok = false; break;
                        }
                    }
                    if (ok) localMatches.add(keyStr);
                }
                return localMatches;
            }));
        }

        List<String> allMatches = new ArrayList<>();
        long attempts = 0;
        for (Future<List<String>> f : futures) {
            List<String> part = f.get();
            allMatches.addAll(part);
            attempts += chunk; // 近似计数
        }

        pool.shutdownNow();
        Instant end = Instant.now();
        BruteForceResult result = new BruteForceResult();
        result.foundKeys = allMatches;
        result.duration = Duration.between(start, end);
        result.attempts = TOTAL_KEYS; // 精确
        return result;
    }
}
