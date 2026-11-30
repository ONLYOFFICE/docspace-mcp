# Tools

The ONLYOFFICE Apps MCP server implements the Tools concept from the MCP specification.

## Toolsets

A toolset is an ONLYOFFICE Apps MCP server extension to the standard MCP Tools concept.
Toolsets provide logical grouping of related tools to organize
ONLYOFFICE Apps functionality into manageable categories.

<!--generate toolsets-start-->

| #   | Toolset Name | Toolset Description                                                                                                                                                                                                            |
| --- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | `ai_rooms`   | Operations for working with AI rooms of the AI Chat section: agents (AI projects), skill sets (Instructions rooms) and knowledge bases (Knowledge rooms). Requires ONLYOFFICE Apps 4.1 or later with AI enabled on the portal. |
| 2   | `files`      | Operations for working with files.                                                                                                                                                                                             |
| 3   | `folders`    | Operations for working with folders, including the 'Files' section (formerly 'My Documents').                                                                                                                                  |
| 4   | `forms`      | Operations for working with form spaces of the Forms app (formerly Form Filling rooms), where people fill out PDF forms and their responses are collected.                                                                     |
| 5   | `people`     | Operations for working with users.                                                                                                                                                                                             |
| 6   | `rooms`      | Operations for working with rooms of the Rooms app.                                                                                                                                                                            |

<!--generate toolsets-end-->

## Regular tools

Regular tools are standard MCP Tools. Each tool corresponds to a specific
ONLYOFFICE Apps operation.

<!--generate tools-start-->

### AI rooms toolset

| #   | Tool Name                 | Tool Description                                                                                                                                                                                                                                                                                                                                                                                        |
| --- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `create_ai_room`          | Create an agent, a skill set or a knowledge base. A skill is a Markdown file uploaded into a skill set with upload_file, starting with a YAML frontmatter with name (lowercase letters, digits and hyphens) and description. Files copied or uploaded into a knowledge base are vectorized for retrieval. An agent holds no files: add skill sets and knowledge bases to it with link_ai_agent_sources. |
| 2   | `delete_ai_room`          | Permanently delete an agent, a skill set or a knowledge base with all its files, bypassing the trash. A deleted skill set or knowledge base is removed from the agents that use it.                                                                                                                                                                                                                     |
| 3   | `get_ai_agent_model`      | Get the chat model of an agent.                                                                                                                                                                                                                                                                                                                                                                         |
| 4   | `get_ai_agent_sources`    | Get the skill sets and knowledge bases of an agent.                                                                                                                                                                                                                                                                                                                                                     |
| 5   | `get_ai_config`           | Get whether AI and vectorization are enabled on the portal.                                                                                                                                                                                                                                                                                                                                             |
| 6   | `get_ai_profiles`         | Get the chat model profiles that an agent can use.                                                                                                                                                                                                                                                                                                                                                      |
| 7   | `get_ai_rooms_folder`     | Get the agents, skill sets and knowledge bases of the AI Chat section. get_rooms_folder does not list them.                                                                                                                                                                                                                                                                                             |
| 8   | `get_ai_skills`           | Get the skills of a skill set, or of all skill sets of an agent.                                                                                                                                                                                                                                                                                                                                        |
| 9   | `get_ai_source_agents`    | Get the agents that use a skill set or a knowledge base.                                                                                                                                                                                                                                                                                                                                                |
| 10  | `link_ai_agent_sources`   | Add skill sets and knowledge bases to an agent. Its members get read access to them.                                                                                                                                                                                                                                                                                                                    |
| 11  | `retry_vectorization`     | Vectorize files of a knowledge base again, such as files whose vectorizationStatus is 2 (failed).                                                                                                                                                                                                                                                                                                       |
| 12  | `set_ai_agent_model`      | Set the chat model of an agent to a profile from get_ai_profiles. It cannot be reset to the portal default afterwards.                                                                                                                                                                                                                                                                                  |
| 13  | `unlink_ai_agent_sources` | Remove skill sets and knowledge bases from an agent.                                                                                                                                                                                                                                                                                                                                                    |

### Files toolset

| #   | Tool Name                  | Tool Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| --- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 14  | `copy_batch_items`         | Copy to a folder.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| 15  | `delete_file`              | Delete a file.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 16  | `download_file_as_text`    | Download a file as text. Text, CSV, Markdown, JSON, XML and YAML files are returned as they are, with their markup, such as the frontmatter of a skill. Documents, spreadsheets, presentations and PDF files are converted to plain text, so their formatting, images and embedded objects are lost.                                                                                                                                                                                                                                                                                                                                       |
| 17  | `get_file_info`            | Get file information.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 18  | `get_office_api_reference` | Look up the Office JavaScript API that run_builder_script scripts are written against. Use it before every run_builder_script call to check the methods the script uses, since the API changes between versions and remembered signatures may be outdated. Without class and query, returns an overview of the editor API with the list of its classes and enumerations; with query, finds classes, methods and enumerations; with class, returns the methods of a class or the values of an enumeration; with class and method, returns the syntax, parameters and an example of a method. The reference is read from api.onlyoffice.com. |
| 19  | `move_batch_items`         | Move to a folder.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| 20  | `prepare_local_upload`     | Reserve a local file path for one upload_local_file call. Save the file to the returned path exactly as it is, without adding an extension, then pass the returned fileId and the file name to upload_local_file. Call it before every upload: each path is used once. All paths are in the same directory.                                                                                                                                                                                                                                                                                                                                |
| 21  | `run_builder_script`       | Run an ONLYOFFICE Document Builder script to create or edit documents, spreadsheets, presentations or PDFs, and wait for it to finish. The Office JavaScript API changes between versions (since 9.4.0, for example, Api.CreateTable takes rows before columns), so do not write the script from memory: look up every class and method it uses with the get_office_api_reference tool first. Returns the saved files in the files field; a file may get a different title than the name passed to builder.SaveFile when the folder already has a file with that name.                                                                     |
| 22  | `update_file`              | Rename a file by setting a new title. The file content is not changed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| 23  | `upload_file`              | Upload a file. To change the content of a file, such as a skill, upload it with the same name and overwrite set to true.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| 24  | `upload_local_file`        | Upload a file of any format, including binary, saved to the path that prepare_local_upload returned, under the given file name. The local file is removed once it is uploaded.                                                                                                                                                                                                                                                                                                                                                                                                                                                             |

> **Note:** The `upload_file` tool supports only text formats, such as `txt` and `md`. The `upload_local_file` tool uploads files of any format, including binary, through a local exchange directory and is available only on the stdio transport.

### Folders toolset

| #   | Tool Name            | Tool Description                                  |
| --- | -------------------- | ------------------------------------------------- |
| 25  | `create_folder`      | Create a folder.                                  |
| 26  | `delete_folder`      | Delete a folder.                                  |
| 27  | `get_folder_content` | Get content of a folder.                          |
| 28  | `get_folder_info`    | Get folder information.                           |
| 29  | `get_my_folder`      | Get the 'Files' folder (formerly 'My Documents'). |
| 30  | `rename_folder`      | Rename a folder.                                  |

### Forms toolset

| #   | Tool Name                      | Tool Description                                                                                                                                             |
| --- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 31  | `create_form_space`            | Create a form space in the Forms app.                                                                                                                        |
| 32  | `get_form_space_info`          | Get form space information.                                                                                                                                  |
| 33  | `get_form_space_security_info` | Get a list of users with their access levels to a form space.                                                                                                |
| 34  | `get_forms_folder`             | Get the form spaces or the form space templates of the Forms app.                                                                                            |
| 35  | `set_form_space_security`      | Invite or remove users from a form space.                                                                                                                    |
| 36  | `update_form_space`            | Rename a form space or change whether it collects the results of filled forms into an XLSX spreadsheet. Use set_form_space_security to change access rights. |

### People toolset

| #   | Tool Name        | Tool Description |
| --- | ---------------- | ---------------- |
| 37  | `get_all_people` | Get all people.  |

### Rooms toolset

| #   | Tool Name                | Tool Description                                                                                                                                         |
| --- | ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 38  | `archive_room`           | Archive a room. AI rooms cannot be archived; delete them with delete_ai_room.                                                                            |
| 39  | `create_room`            | Create a room.                                                                                                                                           |
| 40  | `get_room_access_levels` | Get a list of available room invitation access levels.                                                                                                   |
| 41  | `get_room_info`          | Get room information.                                                                                                                                    |
| 42  | `get_room_security_info` | Get a list of users with their access levels to a room.                                                                                                  |
| 43  | `get_room_types`         | Get a list of available room types.                                                                                                                      |
| 44  | `get_rooms_folder`       | Get the 'Rooms' folder.                                                                                                                                  |
| 45  | `set_room_security`      | Invite or remove users from a room. Removing a user from an agent permanently deletes their chats with it.                                               |
| 46  | `update_room`            | Rename a room by setting a new title. Only the title can be changed; use set_room_security to change access rights and archive_room to archive the room. |

<!--generate tools-end-->

## Meta tools

Meta tools are an ONLYOFFICE Apps MCP server extension to the standard MCP Tools
concept. They provide a dynamic interface for tool discovery and execution,
allowing AI models to interact with tools without requiring all tools to be
loaded simultaneously.

When enabled, regular tools are wrapped into meta tools. Meta tools work in
conjunction with the same toolset and tool configuration options as regular
tools, providing the same level of control over available functionality.

<!--generate meta-tools-start-->

| #   | Meta Tool Name           | Meta Tool Description                                                                                                                                                                           |
| --- | ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `call_tool`              | This is a meta tool for calling a tool. The list of available tools can be obtained using the list_tools meta tool. The input schema can be obtained using the get_tool_input_schema meta tool. |
| 2   | `get_tool_input_schema`  | This is a meta tool for getting an input schema for a specific tool. The list of available tools can be obtained using the list_tools meta tool.                                                |
| 3   | `get_tool_output_schema` | This is a meta tool for getting an output schema for a specific tool. The list of available tools can be obtained using the list_tools meta tool.                                               |
| 4   | `list_tools`             | This is a meta tool for listing available tools of a specific toolset. The list of available toolsets can be obtained using the list_toolsets meta tool.                                        |
| 5   | `list_toolsets`          | This is a meta tool for listing available toolsets. Toolset is a set of available tools.                                                                                                        |

<!--generate meta-tools-end-->


## Resolving tools

The tools resolution process follows a sequence that starts with toolsets, adds explicitly enabled tools, and removes explicitly disabled tools. For the full flowcharts and worked examples, see [Tools resolution](./tools-resolution.md).
