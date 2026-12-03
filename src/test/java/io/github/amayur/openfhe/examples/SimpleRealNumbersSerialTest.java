package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.amayur.openfhe.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

// port of openfhe-python examples/pke/simple-real-numbers-serial.py
public class SimpleRealNumbersSerialTest {
    @TempDir Path tmp;

    String datafolder;
    static final String ccLocation = "/cryptocontext.txt";
    static final String pubKeyLocation = "/key_pub.txt"; // Pub key
    static final String multKeyLocation = "/key_mult.txt"; // relinearization key
    static final String rotKeyLocation = "/key_rot.txt"; // automorphism / rotation key
    static final String cipherOneLocation = "/ciphertext1.txt";
    static final String cipherTwoLocation = "/ciphertext2.txt";
    static final String cipherMultLocation = "/ciphertextMult.txt";
    static final String cipherAddLocation = "/ciphertextAdd.txt";
    static final String cipherRotLocation = "/ciphertextRot.txt";
    static final String cipherRotNegLocation = "/ciphertextRotNegLocation.txt";
    static final String clientVectorLocation = "/clientVectorFromClient.txt";

    static void demarcate(String msg) {
        System.out.println("**************************************************\n");
        System.out.println(msg);
        System.out.println("**************************************************\n");
    }

    static class ServerState {
        final CryptoContext cc;
        final KeyPair kp;
        final int vectorSize;

        ServerState(CryptoContext cc, KeyPair kp, int vectorSize) {
            this.cc = cc;
            this.kp = kp;
            this.vectorSize = vectorSize;
        }
    }

    // simulates a server at startup where we generate a cryptocontext and keys.
    // then, we generate some data (akin to loading raw data on an enclave)
    // before encrypting the data
    ServerState serverSetupAndWrite(int multDepth, int scaleModSize, int batchSize) {
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetBatchSize(batchSize);

        CryptoContext serverCC = GenCryptoContext(parameters);
        serverCC.Enable(PKE);
        serverCC.Enable(KEYSWITCH);
        serverCC.Enable(LEVELEDSHE);
        System.out.println("Cryptocontext generated");

        KeyPair serverKP = serverCC.KeyGen();
        System.out.println("Keypair generated");
        serverCC.EvalMultKeyGen(serverKP.secretKey());
        System.out.println("Eval Mult Keys/ Relinearization keys have been generated");
        serverCC.EvalRotateKeyGen(serverKP.secretKey(), new int[] {1, 2, -1, -2});
        System.out.println("Rotation keys generated");

        double[] vec1 = {1.0, 2.0, 3.0, 4.0};
        double[] vec2 = {12.5, 13.5, 14.5, 15.5};
        double[] vec3 = {10.5, 11.5, 12.5, 13.5};
        System.out.println("\nDisplaying first data vector: ");
        System.out.println(Arrays.toString(vec1));
        System.out.println("\n");

        Plaintext serverP1 = serverCC.MakeCKKSPackedPlaintext(vec1);
        Plaintext serverP2 = serverCC.MakeCKKSPackedPlaintext(vec2);
        Plaintext serverP3 = serverCC.MakeCKKSPackedPlaintext(vec3);
        System.out.println("Plaintext version of first vector: " + serverP1);
        System.out.println("Plaintexts have been generated from complex-double vectors");

        Ciphertext serverC1 = serverCC.Encrypt(serverKP.publicKey(), serverP1);
        Ciphertext serverC2 = serverCC.Encrypt(serverKP.publicKey(), serverP2);
        Ciphertext serverC3 = serverCC.Encrypt(serverKP.publicKey(), serverP3);
        System.out.println("Ciphertexts have been generated from plaintexts");

        // Part 2: We serialize the following:
        //   Cryptocontext, Public key, relinearization (eval mult keys),
        //   rotation keys, some of the ciphertexts
        demarcate("Part 2: Data Serialization (server)");
        assertTrue(SerializeToFile(datafolder + ccLocation, serverCC, BINARY),
                "Exception writing cryptocontext to cryptocontext.txt");
        System.out.println("Cryptocontext serialized");
        assertTrue(SerializeToFile(datafolder + pubKeyLocation, serverKP.publicKey(), BINARY),
                "Exception writing public key to pubkey.txt");
        System.out.println("Public key has been serialized");
        assertTrue(CryptoContext.SerializeEvalMultKey(datafolder + multKeyLocation, BINARY), "Error writing eval mult keys");
        System.out.println("EvalMult/ relinearization keys have been serialized");
        assertTrue(CryptoContext.SerializeEvalAutomorphismKey(datafolder + rotKeyLocation, BINARY), "Error writing rotation keys");
        System.out.println("Rotation keys have been serialized");
        assertTrue(SerializeToFile(datafolder + cipherOneLocation, serverC1, BINARY), "Error writing ciphertext 1");
        assertTrue(SerializeToFile(datafolder + cipherTwoLocation, serverC2, BINARY), "Error writing ciphertext 2");
        return new ServerState(serverCC, serverKP, vec1.length);
    }

    // simulates a client that deserializes the cryptocontext, keys and ciphertexts,
    // operates on them and serializes the results
    void clientProcess() {
        // OpenFHE maintains an internal map of CryptoContext objects; the deserialized context
        // would be the cached one unless the map and the keys are cleared first
        ReleaseAllContexts();
        ClearEvalMultKeys();

        DeserializeResult<CryptoContext> cc = DeserializeCryptoContext(datafolder + ccLocation, BINARY);
        assertTrue(cc.result, "I cannot deserialize the cryptocontext from " + datafolder + ccLocation);
        CryptoContext clientCC = cc.object;
        System.out.println("Client CC deserialized");

        DeserializeResult<PublicKey> pk = DeserializePublicKey(datafolder + pubKeyLocation, BINARY);
        assertTrue(pk.result, "I cannot deserialize the public key from " + datafolder + pubKeyLocation);
        PublicKey clientPublicKey = pk.object;
        System.out.println("Client KP deserialized\n");

        assertTrue(CryptoContext.DeserializeEvalMultKey(datafolder + multKeyLocation, BINARY),
                "Cannot deserialize eval mult keys from " + datafolder + multKeyLocation);
        System.out.println("Deserialized eval mult keys\n");
        assertTrue(CryptoContext.DeserializeEvalAutomorphismKey(datafolder + rotKeyLocation, BINARY),
                "Cannot deserialize eval automorphism keys from " + datafolder + rotKeyLocation);

        DeserializeResult<Ciphertext> c1 = DeserializeCiphertext(datafolder + cipherOneLocation, BINARY);
        assertTrue(c1.result, "Cannot deserialize the ciphertext from " + datafolder + cipherOneLocation);
        System.out.println("Deserialized ciphertext 1\n");
        DeserializeResult<Ciphertext> c2 = DeserializeCiphertext(datafolder + cipherTwoLocation, BINARY);
        assertTrue(c2.result, "Cannot deserialize the ciphertext from " + datafolder + cipherTwoLocation);
        System.out.println("Deserialized ciphertext 2\n");

        Ciphertext clientCiphertextMult = clientCC.EvalMult(c1.object, c2.object);
        Ciphertext clientCiphertextAdd = clientCC.EvalAdd(c1.object, c2.object);
        Ciphertext clientCiphertextRot = clientCC.EvalRotate(c1.object, 1);
        Ciphertext clientCiphertextRotNeg = clientCC.EvalRotate(c1.object, -1);

        // Part 3.5: client Serialization
        demarcate("Part 3.5: Client Serialization of data that has been operated on");
        double[] clientVector1 = {1.0, 2.0, 3.0, 4.0};
        Plaintext clientPlaintext1 = clientCC.MakeCKKSPackedPlaintext(clientVector1);
        Ciphertext clientInitializedEncryption = clientCC.Encrypt(clientPublicKey, clientPlaintext1);
        SerializeToFile(datafolder + cipherMultLocation, clientCiphertextMult, BINARY);
        SerializeToFile(datafolder + cipherAddLocation, clientCiphertextAdd, BINARY);
        SerializeToFile(datafolder + cipherRotLocation, clientCiphertextRot, BINARY);
        SerializeToFile(datafolder + cipherRotNegLocation, clientCiphertextRotNeg, BINARY);
        SerializeToFile(datafolder + clientVectorLocation, clientInitializedEncryption, BINARY);
        System.out.println("Serialized all ciphertexts from client\n");
    }

    // the server deserializes the client's results and decrypts them
    Plaintext[] serverVerification(CryptoContext cc, KeyPair kp, int vectorSize) {
        Ciphertext fromClientMult = DeserializeCiphertext(datafolder + cipherMultLocation, BINARY).object;
        Ciphertext fromClientAdd = DeserializeCiphertext(datafolder + cipherAddLocation, BINARY).object;
        Ciphertext fromClientRot = DeserializeCiphertext(datafolder + cipherRotLocation, BINARY).object;
        Ciphertext fromClientRotNeg = DeserializeCiphertext(datafolder + cipherRotNegLocation, BINARY).object;
        Ciphertext fromClientVec = DeserializeCiphertext(datafolder + clientVectorLocation, BINARY).object;
        System.out.println("Deserialized all data from client on server\n");

        System.out.println("Part 5: Correctness Verification");
        Plaintext mult = cc.Decrypt(kp.secretKey(), fromClientMult);
        Plaintext add = cc.Decrypt(kp.secretKey(), fromClientAdd);
        Plaintext rot = cc.Decrypt(kp.secretKey(), fromClientRot);
        Plaintext rotNeg = cc.Decrypt(kp.secretKey(), fromClientRotNeg);
        Plaintext vec = cc.Decrypt(kp.secretKey(), fromClientVec);
        // we use the vector size to make the output easier to read
        mult.SetLength(vectorSize);
        add.SetLength(vectorSize);
        vec.SetLength(vectorSize);
        rot.SetLength(vectorSize + 1);
        rotNeg.SetLength(vectorSize + 1);
        return new Plaintext[] {mult, add, vec, rot, rotNeg};
    }

    @Test
    public void simpleRealNumbersSerial() throws Exception {
        datafolder = tmp.resolve("demoData").toString();
        Files.createDirectories(Path.of(datafolder));
        System.out.println("This program requires the subdirectory `" + datafolder
                + "' to exist, otherwise you will get\n an error writing serializations.");

        // Set main params
        int multDepth = 5;
        int scaleModSize = 40;
        int batchSize = 32;

        demarcate("Part 1: Cryptocontext generation, key generation, data encryption \n(server)");
        ServerState server = serverSetupAndWrite(multDepth, scaleModSize, batchSize);

        demarcate("Part 3: Client deserialize all data");
        clientProcess();

        demarcate("Part 4: Server deserialization of data from client. ");
        Plaintext[] res = serverVerification(server.cc, server.kp, server.vectorSize);
        Plaintext multRes = res[0], addRes = res[1], vecRes = res[2], rotRes = res[3], rotNegRes = res[4];

        System.out.println(multRes); // EXPECT: 12.5, 27.0, 43.5, 62
        System.out.println(addRes); // EXPECT: 13.5, 15.5, 17.5, 19.5
        System.out.println(vecRes); // EXPECT: [1,2,3,4]
        System.out.println("Displaying 5 elements of a 4-element vector to illustrate rotation");
        System.out.println(rotRes); // EXPECT: [2, 3, 4, noise, noise]
        System.out.println(rotNegRes); // EXPECT: [noise, 1, 2, 3, 4]

        assertClose(new double[] {12.5, 27.0, 43.5, 62}, multRes.GetRealPackedValue(), 1e-4);
        assertClose(new double[] {13.5, 15.5, 17.5, 19.5}, addRes.GetRealPackedValue(), 1e-4);
        assertClose(new double[] {1, 2, 3, 4}, vecRes.GetRealPackedValue(), 1e-4);
        assertClose(new double[] {2, 3, 4}, rotRes.GetRealPackedValue(), 1e-4);
        assertClose(new double[] {1, 2, 3, 4}, Arrays.copyOfRange(rotNegRes.GetRealPackedValue(), 1, 5), 1e-4);
    }
}
