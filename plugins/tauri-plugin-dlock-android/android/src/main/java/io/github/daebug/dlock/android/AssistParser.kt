package io.github.daebug.dlock.android

import android.app.assist.AssistStructure
import android.content.Context
import android.view.View
import android.view.autofill.AutofillId
import org.json.JSONArray
import org.json.JSONObject

/** The text fields of the screen asking for autofill, described for Rust's field finder. */
internal class ParsedForm(
  val packageName: String,
  /** The web page's domain; only kept from a verified browser ([Browsers]), otherwise null. */
  val webDomain: String?,
  /** One id per described field, in the same order as [fieldsJson]. */
  val ids: List<AutofillId>,
  val fieldsJson: String,
)

/** Reads Android's description of the screen (`AssistStructure`). Never reads typed values. */
internal object AssistParser {
  fun parse(context: Context, structure: AssistStructure): ParsedForm {
    val ids = ArrayList<AutofillId>()
    val fields = JSONArray()
    var webDomain: String? = null

    fun visit(node: AssistStructure.ViewNode) {
      if (webDomain == null) webDomain = node.webDomain?.takeIf { it.isNotBlank() }
      val id = node.autofillId
      if (id != null && node.visibility == View.VISIBLE && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
        ids.add(id)
        fields.put(describe(node))
      }
      for (index in 0 until node.childCount) visit(node.getChildAt(index))
    }

    for (index in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(index).rootViewNode)
    val packageName = structure.activityComponent.packageName
    return ParsedForm(packageName, Browsers.verifiedWebDomain(context, packageName, webDomain), ids, fields.toString())
  }

  /** The field's labels and types (the `FieldInfo` Rust reads), no values. */
  private fun describe(node: AssistStructure.ViewNode): JSONObject {
    val html = node.htmlInfo?.attributes.orEmpty().associate { it.first.lowercase() to (it.second ?: "") }
    return JSONObject().apply {
      put("hints", JSONArray(node.autofillHints.orEmpty().toList()))
      put("inputType", node.inputType)
      put("isText", true)
      put("htmlType", html["type"] ?: "")
      put("htmlName", html["name"] ?: "")
      put("htmlId", html["id"] ?: "")
      put("htmlAutocomplete", html["autocomplete"] ?: "")
      put("idEntry", node.idEntry ?: "")
      put("hintText", node.hint ?: "")
    }
  }
}
