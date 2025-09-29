package org.domination.sdes;
import java.util.Arrays;

/**
 * S-DES 算法实现（基于题目给出的置换表、SBOX、EP、P4 等）
 * 只处理单 8-bit 分组的加解密与子密钥生成（10-bit -> k1 k2）
 */
public class SDes {

    // 密钥置换与轮函数相关表（按照题目给定）
    private static final int[] P10 = {3,5,2,7,4,10,1,9,8,6};       // 1-indexed
    private static final int[] P8  = {6,3,7,4,8,5,10,9};
    private static final int[] LS1 = {2,3,4,5,1}; // left shift positions (1-indexed positions mapping)
    private static final int[] LS2 = {3,4,5,1,2};
    private static final int[] IP  = {2,6,3,1,4,8,5,7};
    private static final int[] IP_INV = {4,1,3,5,7,2,8,6};
    private static final int[] EP  = {4,1,2,3,2,3,4,1};
    private static final int[] P4  = {2,4,3,1}; // SPBox

    // SBOX1 and SBOX2 as 2D arrays: rows x cols (rows = 4, cols = 4)
    private static final int[][] SBOX1 = {
            {1,0,3,2},
            {3,2,1,0},
            {0,2,1,3},
            {3,1,0,2}
    };

    private static final int[][] SBOX2 = {
            {0,1,2,3},
            {2,3,1,0},
            {3,0,1,2},
            {2,1,0,3}
    };

    /** 对 1-indexed 置换表 perm 执行置换，输入 bits 为 0/1 数组（长度 >= perm.length） */
    public static int[] permute(int[] bits, int[] perm) {
        int[] out = new int[perm.length];
        for (int i = 0; i < perm.length; i++) {
            out[i] = bits[perm[i]-1];
        }
        return out;
    }

    /** 将 bits（长度为 n）按左移表 shiftMap（1-indexed位置的新序）进行等价左移
     * 这里我们先将 bits 划分为左半和右半，然后对每一半做循环左移(shiftCount)次。
     * 但为兼容性简化，我们直接实现按照 LS1/LS2 给出的“位置映射”，因为题目给出的是移位后的“位置顺序”。 */
    public static int[] leftShiftByMapping(int[] half, int[] mapping) {
        int[] out = new int[half.length];
        for (int i = 0; i < mapping.length; i++) {
            out[i] = half[mapping[i]-1];
        }
        return out;
    }

    /** 生成 k1, k2（每个 8-bit），返回二维数组 [k1, k2] */
    public static int[][] generateSubKeys(int[] key10) {
        if (key10.length != 10) throw new IllegalArgumentException("key10 length must be 10");
        // P10
        int[] p10Result = permute(key10, P10); // 长度10
        // 划分左右半 (5,5)
        int[] left = Arrays.copyOfRange(p10Result, 0, 5);
        int[] right = Arrays.copyOfRange(p10Result, 5, 10);

        // LS1 (按 mapping)
        left = leftShiftByMapping(left, LS1);
        right = leftShiftByMapping(right, LS1);
        int[] combined1 = concat(left, right); // 10 bits
        int[] k1 = permute(combined1, P8);

        // LS2: 在上一次的结果上再次按 LS2
        left = leftShiftByMapping(left, LS2);
        right = leftShiftByMapping(right, LS2);
        int[] combined2 = concat(left, right);
        int[] k2 = permute(combined2, P8);

        return new int[][]{k1, k2};
    }

    /** 连接两个数组 */
    private static int[] concat(int[] a, int[] b) {
        int[] out = new int[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /** 将 8-bit 明文通过 IP -> fk(k1) -> SW -> fk(k2) -> IP^-1 完成加密 */
    public static int[] encryptBlock(int[] plaintext8, int[] key10) {
        int[][] keys = generateSubKeys(key10);
        int[] k1 = keys[0];
        int[] k2 = keys[1];

        int[] ip = permute(plaintext8, IP);
        int[] afterFk1 = fk(ip, k1);
        int[] switched = swapHalves(afterFk1);
        int[] afterFk2 = fk(switched, k2);
        int[] cipher = permute(afterFk2, IP_INV);
        return cipher;
    }

    /** 解密：密钥顺序反过来 */
    public static int[] decryptBlock(int[] cipher8, int[] key10) {
        int[][] keys = generateSubKeys(key10);
        int[] k1 = keys[0];
        int[] k2 = keys[1];

        int[] ip = permute(cipher8, IP);
        int[] afterFk2 = fk(ip, k2);
        int[] switched = swapHalves(afterFk2);
        int[] afterFk1 = fk(switched, k1);
        int[] plain = permute(afterFk1, IP_INV);
        return plain;
    }

    /** 轮函数 fk：输入 8 位（L4,R4），使用子密钥 k（8位） */
    public static int[] fk(int[] input8, int[] subkey8) {
        int[] left = Arrays.copyOfRange(input8, 0, 4);
        int[] right = Arrays.copyOfRange(input8, 4, 8);

        // Expand/Permute EP on right (4 -> 8)
        int[] ep = permute(right, EP); // length 8
        // XOR with subkey
        int[] xor = xorBits(ep, subkey8);
        // Split to two 4-bit for SBOX
        int[] left4 = Arrays.copyOfRange(xor, 0, 4);
        int[] right4 = Arrays.copyOfRange(xor, 4, 8);

        // SBOX substitutions -> each 2-bit output (values 0-3)
        int[] sboxOut = new int[4];
        int[] s1 = sboxLookup(left4, SBOX1);
        int[] s2 = sboxLookup(right4, SBOX2);
        System.arraycopy(s1, 0, sboxOut, 0, 2);
        System.arraycopy(s2, 0, sboxOut, 2, 2);

        // P4
        int[] p4 = permute(sboxOut, P4); // length 4

        int[] leftResult = xorBits(left, p4);
        // 输出拼接：leftResult (4) + right (4) （注意不是左移）
        int[] out = concat(leftResult, right);
        return out;
    }

    /** S-Box 4-bit 输入 -> 2-bit 输出（按照行/列从题目表查找） */
    private static int[] sboxLookup(int[] bits4, int[][] sbox) {
        // bits4: b0 b1 b2 b3 -> row = b0b3 (2 bits), col = b1b2
        int row = bits4[0]*2 + bits4[3];
        int col = bits4[1]*2 + bits4[2];
        int val = sbox[row][col]; // 0..3
        // 输出为 2 位数组（高位在前）
        return new int[]{(val>>1)&1, val&1};
    }

    private static int[] xorBits(int[] a, int[] b) {
        int n = a.length;
        int[] out = new int[n];
        for (int i = 0; i < n; i++) out[i] = (a[i] ^ b[i]) & 1;
        return out;
    }

    private static int[] swapHalves(int[] bits8) {
        int[] left = Arrays.copyOfRange(bits8, 0, 4);
        int[] right = Arrays.copyOfRange(bits8, 4, 8);
        return concat(right, left);
    }

    // ----- 辅助：位与字节转换 -----
    /** 将一个 0/1 的 int[]（长度8）转换为单字节（0-255） */
    public static int bitsToByte(int[] bits8) {
        int v = 0;
        for (int i = 0; i < 8; i++) {
            v = (v<<1) | (bits8[i] & 1);
        }
        return v & 0xFF;
    }

    /** 将 byteValue (0..255) 转换为长度8 的位数组（高位在前） */
    public static int[] byteToBits(int byteValue) {
        int[] bits = new int[8];
        for (int i = 7; i >= 0; i--) {
            bits[i] = byteValue & 1;
            byteValue = byteValue >> 1;
        }
        // 当前 bits: index0 为最高位？我们构造时希望 bits[0] 为最高位
        return bits;
    }

    /** 将十位密钥字符串（"0101010011"）或数组转换为 int[10] */
    public static int[] keyStringToBits(String keyStr) {
        if (keyStr.length() != 10) throw new IllegalArgumentException("Key must be 10 bits");
        int[] bits = new int[10];
        for (int i = 0; i < 10; i++) {
            char c = keyStr.charAt(i);
            if (c != '0' && c != '1') throw new IllegalArgumentException("Key must be binary");
            bits[i] = c - '0';
        }
        return bits;
    }

    /** 把 8 位数组格式化为字符串 0/1 */
    public static String bitsToString(int[] bits) {
        StringBuilder sb = new StringBuilder();
        for (int b : bits) sb.append(b);
        return sb.toString();
    }
}