package com.example.pinvault.demo.networklibraries

import android.content.Context
import coil3.ImageLoader
import coil3.network.okhttp.OkHttpNetworkFetcherFactory
import com.apollographql.apollo.ApolloClient
import com.apollographql.apollo.network.okHttpClient
import com.bumptech.glide.Glide
import com.bumptech.glide.GlideBuilder
import com.bumptech.glide.Registry
import com.bumptech.glide.annotation.GlideModule
import com.bumptech.glide.integration.okhttp3.OkHttpUrlLoader
import com.bumptech.glide.load.model.GlideUrl
import com.bumptech.glide.module.AppGlideModule
import io.github.umutcansu.pinvault.PinVault
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import retrofit2.Retrofit
import retrofit2.converter.scalars.ScalarsConverterFactory
import java.io.InputStream

/*
 * Libraries that take an OkHttpClient: hand them PinVault.getClient() (or your
 * own builder after PinVault.applyTo(builder)) and every request they make is
 * pinned, re-checked per request and recovered on a pin change. Build them
 * after PinVault.init(...) returned InitResult.Ready: getClient() throws before
 * init, and a client taken before the first config is in refuses every
 * handshake and has no recovery. A client taken after that stays valid across
 * pin updates (it reads the live config), so keeping it in a singleton is fine.
 *
 * The README shows these lines; NetworkLibrariesTest makes one request with each.
 */

/** Retrofit: its OkHttpClient is the pinned one. */
fun pinnedRetrofit(baseUrl: String): Retrofit = Retrofit.Builder()
    .baseUrl(baseUrl)
    .client(PinVault.getClient())
    .addConverterFactory(ScalarsConverterFactory.create())
    .build()

/** Ktor: the OkHttp engine over the pinned client (other engines are not pinned). */
fun pinnedKtorClient(): HttpClient = HttpClient(OkHttp) {
    engine { preconfigured = PinVault.getClient() }
}

/** Coil 3: network fetches through the pinned client (coil-network-okhttp). */
fun pinnedCoilImageLoader(context: Context): ImageLoader = ImageLoader.Builder(context)
    .components { add(OkHttpNetworkFetcherFactory(callFactory = { PinVault.getClient() })) }
    .build()

/** Glide at run time: replaces the URL loader of the Glide singleton. */
fun pinGlide(context: Context) {
    Glide.get(context).registry.replace(
        GlideUrl::class.java, InputStream::class.java, OkHttpUrlLoader.Factory(PinVault.getClient())
    )
}

/**
 * Glide with its annotation processor (kapt/ksp `com.github.bumptech.glide:compiler`):
 * the same registration in the app's module. Glide builds its registry on the
 * first `Glide.with(...)`, so PinVault must be Ready by then.
 */
@GlideModule
class PinVaultGlideModule : AppGlideModule() {
    override fun registerComponents(context: Context, glide: Glide, registry: Registry) {
        registry.replace(GlideUrl::class.java, InputStream::class.java, OkHttpUrlLoader.Factory(PinVault.getClient()))
    }

    override fun applyOptions(context: Context, builder: GlideBuilder) {}
}

/** Apollo Kotlin 4: GraphQL over the pinned client. */
fun pinnedApolloClient(serverUrl: String): ApolloClient = ApolloClient.Builder()
    .serverUrl(serverUrl)
    .okHttpClient(PinVault.getClient())
    .build()
