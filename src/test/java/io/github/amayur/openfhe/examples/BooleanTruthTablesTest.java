package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.amayur.openfhe.*;
import java.util.function.IntBinaryOperator;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/binfhe/boolean-truth-tables.py
public class BooleanTruthTablesTest {
    @Test
    public void booleanTruthTables() {
        // Sample Program: Step 1: Set CryptoContext
        BinFHEContext cc = new BinFHEContext();
        System.out.println("Generate cryptocontext\n");
        cc.GenerateBinFHEContext(STD128);
        System.out.println("Finished generating cryptocontext\n");

        // Sample Program: Step 2: Key Generation
        LWEPrivateKey sk = cc.KeyGen();
        System.out.println("Generating the bootstrapping keys...\n");
        cc.BTKeyGen(sk);
        System.out.println("Completed the key generation.\n\n");

        // Sample Program: Step 3: Encryption
        // Encrypt two ciphertexts representing Boolean True (1).
        LWECiphertext ct10 = cc.Encrypt(sk, 1);
        LWECiphertext ct11 = cc.Encrypt(sk, 1);
        // Encrypt two ciphertexts representing Boolean False (0).
        LWECiphertext ct00 = cc.Encrypt(sk, 0);
        LWECiphertext ct01 = cc.Encrypt(sk, 0);

        // Sample Program: Steps 4-10: evaluate each gate on (1,1), (1,0), (0,0), (0,1).
        // XOR_FAST and XNOR_FAST use 1 bootstrap but the probability of failure is higher.
        truthTable(cc, sk, NAND, (a, b) -> 1 - (a & b), ct10, ct11, ct01, ct00);
        truthTable(cc, sk, AND, (a, b) -> a & b, ct10, ct11, ct01, ct00);
        truthTable(cc, sk, OR, (a, b) -> a | b, ct10, ct11, ct01, ct00);
        truthTable(cc, sk, NOR, (a, b) -> 1 - (a | b), ct10, ct11, ct01, ct00);
        truthTable(cc, sk, XOR, (a, b) -> a ^ b, ct10, ct11, ct01, ct00);
        truthTable(cc, sk, XNOR, (a, b) -> 1 - (a ^ b), ct10, ct11, ct01, ct00);
        truthTable(cc, sk, XOR_FAST, (a, b) -> a ^ b, ct10, ct11, ct01, ct00);
        truthTable(cc, sk, XNOR_FAST, (a, b) -> 1 - (a ^ b), ct10, ct11, ct01, ct00);
    }

    static void truthTable(BinFHEContext cc, LWEPrivateKey sk, BINGATE gate, IntBinaryOperator expected,
            LWECiphertext ct10, LWECiphertext ct11, LWECiphertext ct01, LWECiphertext ct00) {
        LWECiphertext[][] inputs = {{ct10, ct11}, {ct10, ct01}, {ct00, ct01}, {ct00, ct11}};
        int[][] bits = {{1, 1}, {1, 0}, {0, 0}, {0, 1}};
        for (int i = 0; i < 4; i++) {
            long result = cc.Decrypt(sk, cc.EvalBinGate(gate, inputs[i][0], inputs[i][1]));
            System.out.println(bits[i][0] + " " + gate + " " + bits[i][1] + " = " + result);
            assertEquals(expected.applyAsInt(bits[i][0], bits[i][1]), result, gate + "(" + bits[i][0] + "," + bits[i][1] + ")");
        }
    }
}
